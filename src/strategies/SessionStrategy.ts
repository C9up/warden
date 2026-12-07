/**
 * Session-based authentication strategy.
 *
 * AdonisJS session guard pattern:
 *   login stores userId in session, subsequent requests check session.
 *
 * @implements MISS-7
 */

import { randomUUID } from "node:crypto";
import type {
	AuthClientResponse,
	AuthResult,
	AuthStrategy,
	UserPayload,
} from "../AuthManager.js";
import { E_WARDEN_INVALID_CONFIG, E_WARDEN_USE_LOGIN } from "../errors.js";
import {
	decodeTokenValue,
	type MintedRememberMeToken,
	mintRememberMeToken,
	type RememberMeToken,
	type RememberMeTokenDriver,
	verifyAndRecycleRememberMeToken,
} from "../RememberMeToken.js";
import type { TokenBlacklist } from "../TokenBlacklist.js";

export interface SessionStore {
	/**
	 * The session's id, reported on the `session_auth:*` events (AdonisJS
	 * `sessionId`). Ream's `Session` carries it; a store that leaves it out
	 * reports none.
	 */
	readonly sessionId?: string;
	get(key: string): unknown;
	/**
	 * Write a value. Named `put` to match the AdonisJS `Session` API (and Ream's
	 * `Session`), so a Ream `Session` satisfies this contract structurally with
	 * no adapter. (Was `set` — which Ream's Session does not implement, so login
	 * threw `session.set is not a function` at runtime.)
	 */
	put(key: string, value: unknown): void;
	forget(key: string): void;
	/**
	 * Rotate the session id while preserving the data. REQUIRED to mitigate
	 * session fixation (CWE-384) at login. Ream's `Session.regenerate()`
	 * implements this; adapters around other session stores MUST too. The
	 * default ream → warden plumbing exposes the `Session` instance
	 * directly so this is wired automatically.
	 */
	regenerate(): void;
	/**
	 * The session's lifetime in seconds, which a revocation has to outlast.
	 * Ream's `Session` carries it; another store may leave it out and set
	 * `sessionAge` instead.
	 */
	readonly config?: { readonly ttl: number };
	/**
	 * Whether ending the session on the server ends every copy of it. Ream's
	 * `Session` answers `false` under the cookie store; a store that leaves it
	 * out is taken to keep its sessions on the server.
	 */
	readonly revocable?: boolean;
}

/** Ream's default session lifetime, two hours. */
const DEFAULT_SESSION_AGE_SECONDS = 7200;

export interface SessionStrategyConfig {
	sessionKey?: string;
	findUser: (id: string | number) => Promise<UserPayload | null>;
	/**
	 * Turn on "keep me signed in". Adonis calls the equivalent flag
	 * `useRememberMeTokens`; without a driver there is nowhere to persist the
	 * token, so passing one IS the opt-in.
	 */
	rememberMeTokens?: RememberMeTokenDriver;
	/**
	 * How long a remember-me token lives. Adonis defaults to two years, and a
	 * number here is SECONDS (`durationToSeconds` semantics).
	 */
	rememberMeAge?: number;
	/**
	 * Cookie name holding the token. Adonis derives `remember_<guard>`; the
	 * default matches the `web` guard an app is most likely migrating.
	 */
	rememberMeCookieName?: string;
	/**
	 * Attributes of the remember-me cookie, over the defaults: `path: "/"`,
	 * `sameSite: "lax"`, and `secure` in production. The cookie is a bearer
	 * credential that lives for years, so it never leaves over plain HTTP or
	 * rides a cross-site POST unless the app says so here.
	 */
	rememberMeCookie?: RememberMeCookieAttributes;
	/**
	 * Revoke each sign-in at logout, as `JwtStrategy`'s `blacklist` revokes a
	 * token: every login gets an id, logout lists it until every copy of the
	 * session has expired, and a session carrying a listed id is signed out.
	 *
	 * What makes a logout hold under the COOKIE session driver, where the
	 * session lives in the browser and nothing on the server can delete it — a
	 * copy taken before the logout, or a request that was running across it and
	 * re-sent the signed-in cookie after, would otherwise be signed in still.
	 * The server-side drivers do not need it: logout rotates the session id and
	 * a request still in flight cannot write the old entry back.
	 *
	 * NAMED DEVIATION: upstream's session guard has no revocation; its cookie
	 * store has both holes.
	 */
	blacklist?: TokenBlacklist;
	/**
	 * Session lifetime in SECONDS, when the session does not carry it (Ream's
	 * does). A revocation is kept for twice this, so it outlives the cookie a
	 * request running across the logout re-issued: Ream's cookie store dates
	 * that cookie from when the request read the session, so it ends within one
	 * lifetime of the logout, however long the request ran. A store that dated
	 * it from the response would need a listing kept as long as its slowest
	 * request.
	 */
	sessionAge?: number;
}

/** What an app may set on the remember-me cookie. */
export interface RememberMeCookieAttributes {
	path?: string;
	domain?: string;
	sameSite?: "lax" | "strict" | "none" | false;
	secure?: boolean;
}

/** Two years, Adonis' `rememberMeTokensAge` default. */
const DEFAULT_REMEMBER_AGE_SECONDS = 63_072_000;

/**
 * The flags a session guard reports about THE CURRENT REQUEST — whether the
 * user was revived from a remember-me cookie, whether one was even tried, and
 * whether `logout()` has run.
 *
 * They live here, in a per-request object, and NOT on the strategy: a strategy
 * is built once from config and shared by every request the app serves, so a
 * flag stored on it would answer the next request with the previous one's
 * truth — a session restored from a cookie would keep looking like one long
 * after, and a logout would make every later request read as logged out.
 * Upstream avoids this by building a fresh guard per request; the strategy is
 * shared here, so the state is what moves.
 */
export interface SessionGuardState {
	/** The user was revived from a remember-me cookie rather than signing in. */
	viaRemember: boolean;
	/** A remember-me cookie was tried at all — whether or not it worked. */
	attemptedViaRemember: boolean;
	/** `logout()` has run during this request. */
	isLoggedOut: boolean;
}

/** A fresh set of per-request flags, all false. */
export function createSessionGuardState(): SessionGuardState {
	return {
		viaRemember: false,
		attemptedViaRemember: false,
		isLoggedOut: false,
	};
}

export class SessionStrategy implements AuthStrategy {
	name = "session";
	#config: SessionStrategyConfig;
	#sessionKey: string;

	constructor(config: SessionStrategyConfig) {
		// A NaN age made every token's expiry NaN, which no "is it past?" test
		// ever caught: the token never expired.
		const age = config.rememberMeAge;
		if (age !== undefined && (!Number.isSafeInteger(age) || age <= 0)) {
			throw new E_WARDEN_INVALID_CONFIG([
				`rememberMeAge must be a positive whole number of seconds, got ${String(age)}`,
			]);
		}
		const sessionAge = config.sessionAge;
		if (
			sessionAge !== undefined &&
			(!Number.isSafeInteger(sessionAge) || sessionAge <= 0)
		) {
			throw new E_WARDEN_INVALID_CONFIG([
				`sessionAge must be a positive whole number of seconds, got ${String(sessionAge)}`,
			]);
		}
		this.#config = config;
		this.#sessionKey = config.sessionKey ?? "auth_user_id";
	}

	/** The cookie the remember-me token travels in. */
	get rememberMeCookieName(): string {
		return this.#config.rememberMeCookieName ?? "remember_web";
	}

	/** The remember-me cookie's attributes the app configured, if any. */
	get rememberMeCookie(): RememberMeCookieAttributes | undefined {
		return this.#config.rememberMeCookie;
	}

	/** Whether "keep me signed in" is wired at all. */
	get usesRememberMeTokens(): boolean {
		return this.#config.rememberMeTokens !== undefined;
	}

	/** The session key the user id is stored under (AdonisJS `sessionKeyName`). */
	get sessionKeyName(): string {
		return this.#sessionKey;
	}

	/** The cookie key the remember-me token is stored under (AdonisJS `rememberMeKeyName`). */
	get rememberMeKeyName(): string {
		return this.rememberMeCookieName;
	}

	#rememberMeAge(): number {
		return this.rememberMeAgeSeconds;
	}

	/** How long a remember-me token lives, in SECONDS (the cookie's max-age). */
	get rememberMeAgeSeconds(): number {
		return this.#config.rememberMeAge ?? DEFAULT_REMEMBER_AGE_SECONDS;
	}

	/**
	 * Mint a remember-me token for `user` and return the cookie value the caller
	 * must set. `null` when the feature is not wired.
	 */
	async issueRememberMeToken(user: UserPayload): Promise<string | null> {
		return (await this.#mint(user))?.value ?? null;
	}

	/**
	 * Mint and persist a remember-me token for `user`, as an object (AdonisJS
	 * `createRememberToken`): its `value` is the cookie value wrapped in a
	 * redacting `Secret`. `null` when the feature is not wired.
	 */
	async createRememberMeToken(
		user: UserPayload,
	): Promise<RememberMeToken | null> {
		return (await this.#mint(user))?.token ?? null;
	}

	async #mint(user: UserPayload): Promise<MintedRememberMeToken | null> {
		const driver = this.#config.rememberMeTokens;
		if (!driver) return null;
		const minted = mintRememberMeToken(user.id, this.#rememberMeAge());
		await driver.create(minted.stored);
		return minted;
	}

	/**
	 * Authenticate from a remember-me cookie, and RECYCLE it: the returned
	 * `cookieValue` must replace the one the browser holds.
	 *
	 * The user is re-read through `findUser`, never trusted from the token — a
	 * token outlives the row it points at, and a deleted or disabled account
	 * must not walk back in through a cookie.
	 *
	 * `rememberMeToken` is the recycled token, never the consumed one: what
	 * `session_auth:authentication_succeeded` reports.
	 */
	async authenticateViaRememberMeToken(
		cookieValue: unknown,
		state?: SessionGuardState,
	): Promise<{
		user: UserPayload;
		cookieValue: string;
		rememberMeToken: RememberMeToken;
	} | null> {
		const driver = this.#config.rememberMeTokens;
		if (!driver) return null;
		if (state) state.attemptedViaRemember = true;

		const recycled = await verifyAndRecycleRememberMeToken(
			driver,
			cookieValue,
			this.#rememberMeAge(),
		);
		if (!recycled) return null;

		const user = await this.#config.findUser(recycled.userId);
		if (!user) return null;

		if (state) state.viaRemember = true;
		// A revived session has not stepped up (seatSession forgets the marker
		// too): `findUser`'s own `mfa` field must not satisfy `@RequireMfa()`
		// on the request the cookie was replayed on.
		return {
			user: { ...user, mfa: false },
			cookieValue: recycled.value,
			rememberMeToken: recycled.token,
		};
	}

	/**
	 * Drop the token behind `cookieValue`. Called on logout so the persistent
	 * credential dies with the session — Adonis deletes the row too.
	 */
	async revokeRememberMeToken(cookieValue: unknown): Promise<void> {
		const driver = this.#config.rememberMeTokens;
		if (!driver) return;
		const decoded = decodeTokenValue(cookieValue);
		if (!decoded) return;
		await driver.delete(decoded.identifier);
	}

	/** Authenticate via email/password — stores user ID in session. */
	async authenticate(
		_credentials: { email: string; password: string },
		_context?: { session?: SessionStore },
	): Promise<AuthResult> {
		// Session strategy doesn't handle password verification — that's done
		// by the caller. We throw a warden error (E_WARDEN_USE_LOGIN) so AuthManager's
		// try/catch (which swallows generic errors into a soft AuthResult)
		// re-throws this one — the design boundary stays unmissable even when
		// a caller routes through `authManager.authenticate()` instead of
		// `strategy.authenticate()` directly.
		throw new E_WARDEN_USE_LOGIN();
	}

	/** Verify session — check if user ID is stored in session. */
	async verify(_token: string): Promise<AuthResult> {
		return {
			authenticated: false,
			error:
				"SessionStrategy.verify() requires context. Use verifyWithContext().",
		};
	}

	/** Verify session with context — check if user ID is stored in session. */
	async verifyWithContext(
		_token: string,
		context?: { session?: SessionStore },
	): Promise<AuthResult> {
		if (!context?.session) return { authenticated: false, error: "No session" };
		const userId = context.session.get(this.#sessionKey);
		if (!userId) return { authenticated: false, error: "No session user" };
		if (typeof userId !== "string" && typeof userId !== "number")
			return { authenticated: false, error: "Invalid session data" };
		if (await this.#revoked(context.session)) {
			// Forgotten, not just refused: a cookie session re-sent as it came in
			// would carry the revoked sign-in on, and outlive its listing.
			this.#unseat(context.session);
			return { authenticated: false, error: "Session revoked" };
		}
		const user = await this.#config.findUser(userId);
		if (!user) return { authenticated: false, error: "User not found" };
		// `mfa` is this SESSION's step-up, whatever `findUser` said (see
		// markMfaVerified).
		return {
			authenticated: true,
			user: { ...user, mfa: context.session.get(this.#mfaKey()) === true },
		};
	}

	/**
	 * Login a user — store their ID in the session.
	 *
	 * Rotates the session id BEFORE writing the authenticated user id, so an
	 * attacker who fed the victim a pre-login session cookie (classic
	 * session-fixation attack, CWE-384) ends up holding a now-discarded id
	 * while the victim continues under a fresh one. The driver-side cookie
	 * migration is handled by Ream's `SessionMiddleware` on the response
	 * path — see `wasRegenerated()` there.
	 */
	/**
	 * Seat a user in the session, without deciding HOW they got there.
	 *
	 * Split out from {@link login} because the remember-me path needs the seat
	 * but not the flags: `login()` means a password was typed, and resetting
	 * `viaRemember` there would erase the very fact a cookie-revived session
	 * exists to report.
	 */
	seatSession(user: UserPayload, session: SessionStore): void {
		if (session.revocable === false && !this.#config.blacklist) {
			// Refused rather than signed in: on this store a logout could never
			// hold — a copy of the cookie, or one re-sent by a request running
			// across the logout, would stay signed in until it expired.
			throw Object.assign(
				new E_WARDEN_INVALID_CONFIG([
					"This session store keeps the session in the browser and cannot revoke a sign-in. Give the session guard a `blacklist`, or use a server-side session store (database, redis).",
				]),
				{
					help: "new SessionStrategy({ findUser, blacklist: new TokenBlacklist(new RedisBlacklistDriver(client)) })",
				},
			);
		}
		session.regenerate();
		session.put(this.#sessionKey, user.id);
		// What a logout revokes: one sign-in, not the user's every device.
		session.put(this.#signInKey(), randomUUID());
		// A new sign-in has not stepped up yet, whatever the session held before.
		session.forget(this.#mfaKey());
	}

	/**
	 * Record that this session completed an MFA step-up (`MfaManager.verify()`
	 * succeeded), which `@RequireMfa()` requires. Cleared by the next sign-in
	 * and by logout.
	 */
	markMfaVerified(session: SessionStore): void {
		session.put(this.#mfaKey(), true);
	}

	/** The session key of the step-up marker, beside the user id's. */
	#mfaKey(): string {
		return `${this.#sessionKey}_mfa`;
	}

	/** The session key of this sign-in's id, which a logout revokes. */
	#signInKey(): string {
		return `${this.#sessionKey}_sid`;
	}

	/** Drop every key a sign-in wrote. */
	#unseat(session: SessionStore): void {
		session.forget(this.#sessionKey);
		session.forget(this.#mfaKey());
		session.forget(this.#signInKey());
	}

	/**
	 * Whether the blacklist refuses this session's sign-in. A session with no
	 * sign-in id is refused too, as `JwtStrategy` refuses a token with no `jti`:
	 * it could never be revoked, so letting it through would keep the hole open.
	 */
	async #revoked(session: SessionStore): Promise<boolean> {
		const blacklist = this.#config.blacklist;
		if (!blacklist) return false;
		const signIn = session.get(this.#signInKey());
		if (typeof signIn !== "string" || signIn.length === 0) return true;
		return blacklist.isRevoked(signIn);
	}

	async login(
		user: UserPayload,
		session: SessionStore,
		state?: SessionGuardState,
	): Promise<void> {
		this.seatSession(user, session);
		if (state) {
			state.isLoggedOut = false;
			// A password was typed: this session is no longer "via remember",
			// even if a cookie was tried earlier in the same request. Without
			// the reset the flag would stay true and a re-auth prompt would
			// never fire.
			state.viaRemember = false;
		}
	}

	/**
	 * The session entry a test client needs to be `user` (AdonisJS
	 * `authenticateAsClient`).
	 *
	 * Returns the same key `login()` writes, so the request is authenticated by
	 * the guard's own logic rather than by the test knowing where the id lives.
	 */
	authenticateAsClient(user: UserPayload): AuthClientResponse {
		return {
			session: {
				[this.#sessionKey]: user.id,
				[this.#signInKey()]: randomUUID(),
			},
		};
	}

	/**
	 * Logout — remove the user id from the session, and rotate its id.
	 *
	 * Rotating is the named deviation (upstream only forgets the key): the old
	 * id is what a request still running holds, and with the old entry gone it
	 * has nothing to write its signed-in copy back to. A copy of the old id
	 * points at nothing either. With a `blacklist`, the sign-in is also listed,
	 * which is what holds under the cookie driver.
	 *
	 * The remember-me token is revoked separately through
	 * {@link revokeRememberMeToken}, because only the caller holds the cookie.
	 */
	async logout(
		session: SessionStore,
		state?: SessionGuardState,
	): Promise<void> {
		const signIn = session.get(this.#signInKey());
		if (this.#config.blacklist && typeof signIn === "string") {
			const age =
				session.config?.ttl ??
				this.#config.sessionAge ??
				DEFAULT_SESSION_AGE_SECONDS;
			await this.#config.blacklist.revoke(signIn, Date.now() + age * 2000);
		}
		this.#unseat(session);
		session.regenerate();
		if (state) {
			state.viaRemember = false;
			state.attemptedViaRemember = false;
			state.isLoggedOut = true;
		}
	}
}
