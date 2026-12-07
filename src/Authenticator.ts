/**
 * Authenticator — a PER-REQUEST authentication contract (AdonisJS
 * `@adonisjs/auth` `Authenticator` parity), attached as `ctx.auth`.
 *
 * Why it exists: before this, `ctx.auth` was a plain data object with no
 * methods, so an INLINE route handler (`router.post('/login', handler)`) had no
 * way to authenticate on demand — only the `@Guard` decorator path worked, and
 * that reads `ctx.route.controller/action`, which inline/functional routes don't
 * expose. This contract makes `await ctx.auth.authenticate()` /
 * `ctx.auth.use('session').login(user)` work anywhere, exactly like Adonis.
 *
 * Warden stays agnostic: the Authenticator is built from the {@link AuthManager}
 * (resolved via `ctx.containerResolver`) + the request `ctx`; it never imports
 * `@c9up/ream`.
 */

import type {
	AccessToken,
	CreateAccessTokenOptions,
	TokenOwner,
} from "./AccessToken.js";
import type {
	AuthClientResponse,
	AuthManager,
	AuthResult,
	AuthStrategy,
	UserPayload,
} from "./AuthManager.js";
import { readBearerToken } from "./bearer.js";
import {
	E_UNAUTHORIZED_ACCESS,
	E_WARDEN_AUTH_STRATEGY_ERROR,
	E_WARDEN_INVALID_CONFIG,
	E_WARDEN_NO_SESSION,
	E_WARDEN_REMEMBER_ME_UNAVAILABLE,
	E_WARDEN_STRATEGY_CANNOT_ISSUE,
	E_WARDEN_STRATEGY_HAS_NO_CLIENT,
} from "./errors.js";
import type { WardenContext } from "./middleware.js";
import type { RememberMeToken } from "./RememberMeToken.js";
import type { Scope } from "./rights/types.js";
import { sanitizePayload } from "./sanitize.js";
import {
	createSessionGuardState,
	type RememberMeCookieAttributes,
	type SessionGuardState,
	type SessionStore,
} from "./strategies/SessionStrategy.js";
import { inProduction } from "./vendor/nodeEnv.js";

/**
 * Guard names Warden accepts for the API-key / access-tokens driver. AdonisJS
 * names the driver `access_tokens`; the legacy `api-key` spelling stays valid so
 * existing `@Guard('api-key')` routes and configs keep working.
 */
export const API_KEY_GUARD_NAMES: readonly string[] = [
	"access_tokens",
	"api-key",
];

interface StrategyWithContext extends AuthStrategy {
	verifyWithContext(token: string, ctx: unknown): Promise<AuthResult>;
}

/**
 * The strategy behind a guard name, or `undefined` when nothing is registered
 * under it.
 *
 * `getStrategy()` throws for an unknown name — correct when an application
 * asks for a guard by name, wrong here: this is a capability probe across a
 * list, and a name that resolves to nothing simply is not a session guard.
 */
function strategyOrUndefined(
	auth: AuthManager,
	name: string,
): AuthStrategy | undefined {
	try {
		return auth.getStrategy(name);
	} catch {
		return undefined;
	}
}

/**
 * A guard that can keep a user signed in: mint a token, name its cookie, read
 * one back, and seat the session that follows.
 */
interface RememberMeIssuer {
	issueRememberMeToken(user: UserPayload): Promise<string | null>;
	/**
	 * The minted token as an object, for `session_auth:login_succeeded`.
	 * Optional: a guard without it is sent only the value, and its event
	 * carries no token.
	 */
	createRememberMeToken?(user: UserPayload): Promise<RememberMeToken | null>;
	authenticateViaRememberMeToken(
		cookieValue: unknown,
		state?: SessionGuardState,
	): Promise<{
		user: UserPayload;
		cookieValue: string;
		rememberMeToken?: RememberMeToken;
	} | null>;
	seatSession(user: UserPayload, session: SessionStore): void;
	revokeRememberMeToken(cookieValue: unknown): Promise<void>;
	readonly rememberMeCookieName: string;
	readonly rememberMeAgeSeconds: number;
	/** Overrides of the cookie attributes; the defaults below otherwise. */
	readonly rememberMeCookie?: RememberMeCookieAttributes;
}

/**
 * The remember-me cookie's attributes. Ream has no application-wide cookie
 * defaults to inherit (AdonisJS takes them from `config/app.ts`), so they are
 * set here: a credential that lives for years is `Secure` in production,
 * `SameSite=Lax`, and scoped to the whole site.
 */
function rememberMeCookieOptions(
	strategy: RememberMeIssuer,
): Record<string, unknown> {
	return {
		path: "/",
		sameSite: "lax",
		secure: inProduction(),
		...strategy.rememberMeCookie,
		maxAge: strategy.rememberMeAgeSeconds,
		httpOnly: true,
	};
}

/**
 * Structural, like every other capability probe here: a guard an application
 * wrote itself, carrying the same three members, keeps users signed in just as
 * well as the one shipped with the package.
 */
function isRememberMeIssuer(
	strategy: AuthStrategy,
): strategy is AuthStrategy & RememberMeIssuer {
	return (
		typeof Reflect.get(strategy, "issueRememberMeToken") === "function" &&
		typeof Reflect.get(strategy, "authenticateViaRememberMeToken") ===
			"function" &&
		typeof Reflect.get(strategy, "seatSession") === "function" &&
		typeof Reflect.get(strategy, "revokeRememberMeToken") === "function" &&
		typeof Reflect.get(strategy, "rememberMeCookieName") === "string" &&
		typeof Reflect.get(strategy, "rememberMeAgeSeconds") === "number"
	);
}

/** Whether the guard behind `name` authenticates from the request context. */
function isSessionGuard(auth: AuthManager, name: string): boolean {
	const strategy = strategyOrUndefined(auth, name);
	return strategy !== undefined && hasVerifyWithContext(strategy);
}

function hasVerifyWithContext(
	strategy: AuthStrategy,
): strategy is StrategyWithContext {
	return typeof Reflect.get(strategy, "verifyWithContext") === "function";
}

/**
 * A guard that mints and revokes access tokens (`ApiKeyStrategy`, or one an
 * application wrote with the same two members).
 */
interface AccessTokenIssuer {
	createToken(
		user: TokenOwner,
		abilities?: string[],
		options?: CreateAccessTokenOptions,
	): Promise<AccessToken>;
	invalidateToken(value: string): Promise<boolean>;
}

function isAccessTokenIssuer(
	strategy: AuthStrategy,
): strategy is AuthStrategy & AccessTokenIssuer {
	return (
		typeof Reflect.get(strategy, "createToken") === "function" &&
		typeof Reflect.get(strategy, "invalidateToken") === "function"
	);
}

/**
 * What a test seam hands back is the strategy's own business; this only checks
 * it is the object the harness reads fields from.
 */
function isAuthClientResponse(value: unknown): value is AuthClientResponse {
	return typeof value === "object" && value !== null;
}

/**
 * The credential a token guard reads from a request: the API-key header first
 * for an API-key guard name, the Bearer token first for any other — the same
 * pick {@link tryAuthenticate} makes, so the token revoked is the one that
 * authenticated.
 */
function tokenCredentialFor(
	strategyName: string,
	creds: ExtractedCredentials,
): string {
	return API_KEY_GUARD_NAMES.includes(strategyName)
		? creds.apiKey || creds.bearerToken
		: creds.bearerToken || creds.apiKey;
}

/** The credentials Warden extracts from a request, independent of guard list. */
export interface ExtractedCredentials {
	bearerToken: string;
	apiKey: string;
	/** The whole `Authorization` header when its scheme is Basic, else `""`. */
	basicAuth: string;
	session: SessionStore | undefined;
}

/**
 * The challenge of a Basic guard (`BasicAuthStrategy.challenge`), or undefined
 * for any other guard. Structural, like the other capability probes: a Basic
 * guard is one that has a challenge to send.
 */
function basicChallengeOf(
	strategy: AuthStrategy | undefined,
): string | undefined {
	const challenge: unknown =
		strategy === undefined ? undefined : Reflect.get(strategy, "challenge");
	return typeof challenge === "string" ? challenge : undefined;
}

/**
 * Resolve the header the API-key guard reads its key from. Prefers the
 * registered guard's `headerName` (under either accepted guard name), else the
 * `x-api-key` default. Never throws.
 */
function resolveApiKeyHeader(auth: AuthManager): string {
	for (const name of API_KEY_GUARD_NAMES) {
		try {
			const s = auth.getStrategy(name);
			const header = "headerName" in s ? s.headerName : undefined;
			if (typeof header === "string" && header.length > 0) return header;
		} catch {
			// Guard not registered under this name — try the next.
		}
	}
	return "x-api-key";
}

/**
 * Extract the request's credentials once — a Bearer token, an API key (read from
 * the configured header, matched case-insensitively), and the session store.
 * Shared by `wardenMiddleware`, `silentAuth`, and the Authenticator so all three
 * read credentials identically.
 */
export function extractCredentials(
	ctx: WardenContext,
	auth: AuthManager,
): ExtractedCredentials {
	const headers = ctx.request.headers();
	const authHeader = headers.authorization ?? "";
	const bearerToken = readBearerToken(authHeader);
	// The scheme is case-insensitive (RFC 7235); the strategy decodes the rest.
	const basicAuth = /^basic\s/i.test(authHeader) ? authHeader : "";
	// HTTP header names are case-insensitive; runtimes lowercase incoming keys,
	// so normalise the configured header name before the lookup.
	const apiKey = headers[resolveApiKeyHeader(auth).toLowerCase()] ?? "";
	return { bearerToken, apiKey, basicAuth, session: ctx.session };
}

/** Outcome of {@link tryAuthenticate}. */
export interface AuthAttempt {
	result: AuthResult | null;
	/** Name of the guard that authenticated (only when `result.authenticated`). */
	viaGuard?: string;
	attemptCount: number;
	crashCount: number;
}

/**
 * Try each declared guard in order — session guards via `verifyWithContext()`,
 * others via `verify(token)` with native-first credential fallback.
 * Distinguishes crashes (strategy threw / `strategyCrash`) from credential
 * rejections so the caller can return 500 vs 401.
 */
async function tryAuthenticate(
	auth: AuthManager,
	strategies: string[],
	creds: ExtractedCredentials,
): Promise<AuthAttempt> {
	const { basicAuth, session } = creds;
	let result: AuthResult | null = null;
	let viaGuard: string | undefined;
	let attemptCount = 0;
	let crashCount = 0;
	for (const strategyName of strategies) {
		try {
			let r: AuthResult;
			// A session guard is one that can verify FROM THE REQUEST CONTEXT,
			// not one registered under a particular name. `guards: { web:
			// sessionGuard(...) }` is the documented config shape, and matching
			// on the literal "session" sent it down the bearer-token path — so
			// `auth.use('web').authenticate()` never read the session at all.
			const strategy = strategyOrUndefined(auth, strategyName);
			const verifyWithContext =
				strategy && hasVerifyWithContext(strategy)
					? strategy.verifyWithContext
					: undefined;
			if (verifyWithContext !== undefined) {
				attemptCount++;
				r = await verifyWithContext.call(strategy, "", { session });
				// The session path bypasses AuthManager.verify(), so apply the
				// same prototype-pollution guard JWT / api-key users get there.
				if (r.user) sanitizePayload(r.user);
			} else if (basicChallengeOf(strategy) !== undefined) {
				// A Basic guard reads the Authorization header itself, and only
				// that: a Bearer token or an API key is not a password.
				if (!basicAuth) continue;
				attemptCount++;
				r = await auth.verify(basicAuth, strategyName);
			} else {
				// Native-first credential, other transport as fallback so a
				// single-credential client still authenticates (and an invalid
				// Bearer no longer masks a valid API key for the api-key guard).
				const credential = tokenCredentialFor(strategyName, creds);
				if (!credential) continue;
				attemptCount++;
				r = await auth.verify(credential, strategyName);
			}
			if (r.authenticated) {
				result = r;
				viaGuard = strategyName;
				break;
			}
			if (r.strategyCrash === true) {
				crashCount++;
				console.error(
					`[warden] strategy '${strategyName}' threw during verify(): ${r.error ?? "unknown error"}`,
				);
			}
		} catch (err) {
			// AuthManager rethrows warden's own errors — treat these
			// as crashes too (config errors, SessionStrategy.USE_LOGIN, etc.).
			crashCount++;
			console.error(
				`[warden] strategy '${strategyName}' threw during verify():`,
				err,
			);
		}
	}
	return { result, viaGuard, attemptCount, crashCount };
}

/**
 * A named-guard accessor (AdonisJS `auth.use('web')`). Exposes the stateful
 * `login()`/`logout()` for session guards plus per-guard `authenticate()`.
 */
export class GuardAccessor {
	readonly #ctx: WardenContext;
	readonly #auth: AuthManager;
	readonly #name: string;
	readonly #parent: Authenticator;
	/**
	 * The session-guard flags for THIS request. They live on the accessor —
	 * which the Authenticator builds and caches per request — and never on the
	 * strategy, which is built once from config and shared by every request.
	 */
	readonly #state: SessionGuardState = createSessionGuardState();

	constructor(
		ctx: WardenContext,
		auth: AuthManager,
		name: string,
		parent: Authenticator,
	) {
		this.#ctx = ctx;
		this.#auth = auth;
		this.#name = name;
		this.#parent = parent;
	}

	/** The user, only if the request authenticated via THIS guard. */
	get user(): UserPayload | undefined {
		return this.#parent.authenticatedViaGuard === this.#name
			? this.#parent.user
			: undefined;
	}

	get isAuthenticated(): boolean {
		return this.user !== undefined;
	}

	/** Whether this guard was tried during the request (AdonisJS guard parity). */
	get authenticationAttempted(): boolean {
		return this.#parent.attemptedVia(this.#name);
	}

	/**
	 * The user, or `E_UNAUTHORIZED_ACCESS` when this guard did not authenticate
	 * the request (AdonisJS `guard.getUserOrFail()`).
	 */
	getUserOrFail(): UserPayload {
		const user = this.user;
		if (user === undefined) {
			throw new E_UNAUTHORIZED_ACCESS("Unauthorized access", {
				guardDriverName: this.#name,
			});
		}
		return user;
	}

	/**
	 * Authenticate through this guard and say whether it worked, without
	 * throwing on a credential rejection (AdonisJS `guard.check()`). A crashed
	 * strategy still throws: an outage is not a guest.
	 */
	async check(): Promise<boolean> {
		try {
			await this.authenticate();
			return true;
		} catch (err) {
			if (err instanceof E_UNAUTHORIZED_ACCESS) return false;
			throw err;
		}
	}

	/**
	 * What a test client sends to be a user through this guard (AdonisJS
	 * `guard.authenticateAsClient`). The arguments are the strategy's own: a
	 * user for a session guard, a user plus abilities for a token guard.
	 */
	async authenticateAsClient(...args: unknown[]): Promise<AuthClientResponse> {
		const strategy = this.#auth.getStrategy(this.#name);
		const seam: unknown = Reflect.get(strategy, "authenticateAsClient");
		if (typeof seam !== "function") {
			throw Object.assign(
				new E_WARDEN_STRATEGY_HAS_NO_CLIENT([
					`Auth strategy '${this.#name}' has no authenticateAsClient() — it cannot forge a client request.`,
				]),
				{
					help: "Implement authenticateAsClient() on the strategy, or authenticate through a real login in the test.",
				},
			);
		}
		const response: unknown = await Reflect.apply(seam, strategy, args);
		if (!isAuthClientResponse(response)) {
			throw new E_WARDEN_STRATEGY_HAS_NO_CLIENT([
				`Auth strategy '${this.#name}' answered authenticateAsClient() with no client response.`,
			]);
		}
		return response;
	}

	/**
	 * Mint an access token for `user` through this guard (AdonisJS
	 * `auth.use('api').createToken(user, abilities, options)`). The returned
	 * token carries its `value` this once: hand it to the client now.
	 */
	async createToken(
		user: TokenOwner,
		abilities?: string[],
		options?: CreateAccessTokenOptions,
	): Promise<AccessToken> {
		return this.#tokenIssuer().createToken(user, abilities, options);
	}

	/**
	 * Revoke the access token this request came in with (AdonisJS
	 * `auth.use('api').invalidateToken()`) — the sign-out of a token client.
	 * Answers whether it existed; `E_UNAUTHORIZED_ACCESS` when the request
	 * carries no token, as upstream.
	 */
	async invalidateToken(): Promise<boolean> {
		const issuer = this.#tokenIssuer();
		const value = tokenCredentialFor(
			this.#name,
			extractCredentials(this.#ctx, this.#auth),
		);
		if (!value) {
			throw new E_UNAUTHORIZED_ACCESS("Unauthorized access", {
				guardDriverName: this.#name,
			});
		}
		return issuer.invalidateToken(value);
	}

	#tokenIssuer(): AccessTokenIssuer {
		const strategy = this.#auth.getStrategy(this.#name);
		if (!isAccessTokenIssuer(strategy)) {
			throw Object.assign(
				new E_WARDEN_STRATEGY_CANNOT_ISSUE([
					`Guard '${this.#name}' does not issue access tokens.`,
				]),
				{
					help: "createToken()/invalidateToken() belong to an access-tokens guard (apiKeyGuard). A JWT guard signs with auth.issueFor(user, guard).",
				},
			);
		}
		return strategy;
	}

	/**
	 * Whether the user was revived from a remember-me cookie rather than
	 * signing in.
	 *
	 * This is the distinction that lets an app demand the password again before
	 * something sensitive — changing an email, spending money, deleting an
	 * account.
	 */
	get viaRemember(): boolean {
		return this.#state.viaRemember;
	}

	/** Whether a remember-me cookie was tried at all on this request. */
	get attemptedViaRemember(): boolean {
		return this.#state.attemptedViaRemember;
	}

	/**
	 * Whether `logout()` has run during this request.
	 *
	 * A handler that logs out and then keeps working — clearing a cart, writing
	 * an audit line — could not otherwise tell the session was already gone.
	 */
	get isLoggedOut(): boolean {
		return this.#state.isLoggedOut;
	}

	/**
	 * Revive the user from a remember-me cookie, recording on this request that
	 * one was tried and whether it worked.
	 *
	 * The returned `cookieValue` must replace the one the browser holds: the
	 * token is single-use and is recycled on every successful revival.
	 */
	authenticateViaRememberMeToken(
		cookieValue: unknown,
	): Promise<{ user: UserPayload; cookieValue: string } | null> {
		return this.#auth.authenticateViaRememberMeToken(
			cookieValue,
			this.#name,
			this.#state,
		);
	}

	/**
	 * Authenticate the request using only this guard, resolving to the user
	 * (throws `E_UNAUTHORIZED_ACCESS` on failure).
	 */
	authenticate(): Promise<UserPayload> {
		return this.#parent.authenticateUsing([this.#name]);
	}

	/**
	 * Revive this request from the remember-me cookie, if the browser holds one.
	 *
	 * The token is single-use: a success recycles the cookie and re-seats the
	 * session, so a stolen copy stops working the moment the real user comes
	 * back, and the rest of the request sees an ordinary signed-in user.
	 */
	async tryRememberMeCookie(): Promise<
		{ user: UserPayload; rememberMeToken?: RememberMeToken } | undefined
	> {
		const read = this.#ctx.request.encryptedCookie;
		const write = this.#ctx.response.encryptedCookie;
		const session = this.#ctx.session;
		if (!read || !write || !session) return undefined;

		const strategy = strategyOrUndefined(this.#auth, this.#name);
		if (!strategy || !isRememberMeIssuer(strategy)) return undefined;

		const cookie = read.call(this.#ctx.request, strategy.rememberMeCookieName);
		if (!cookie) return undefined;

		const revived = await strategy.authenticateViaRememberMeToken(
			cookie,
			this.#state,
		);
		if (!revived) return undefined;
		// A revival is never a step-up, whichever guard performed it: a guard
		// the application wrote itself may hand back its row untouched, and an
		// "MFA enabled" column on it must not satisfy `@RequireMfa()`.
		const user: UserPayload = { ...revived.user, mfa: false };
		// Same guard as every other path into `ctx.auth.user`, and BEFORE the
		// session is seated with it: `findUser` may hand back a JSON-decoded
		// row carrying an own `__proto__` / `constructor` key.
		sanitizePayload(user);

		write.call(
			this.#ctx.response,
			strategy.rememberMeCookieName,
			revived.cookieValue,
			rememberMeCookieOptions(strategy),
		);
		// Seat the session WITHOUT `login()`: that method means a password was
		// typed, and it clears `viaRemember` — the one thing this path exists to
		// report, and what an app checks before letting someone change an email
		// or spend money.
		strategy.seatSession(user, session);
		// The recycled token, never the consumed one, for the event.
		return { user, rememberMeToken: revived.rememberMeToken };
	}

	/**
	 * Log a user in through this guard (session guards).
	 *
	 * `remember` mints a remember-me token and writes it as an ENCRYPTED,
	 * httpOnly cookie — the cookie IS the credential, so anyone who can read it
	 * can present it. Without `remember`, any cookie the browser still holds is
	 * cleared: signing in without ticking the box has to REVOKE the standing
	 * permission, not leave it in place.
	 */
	async login(user: UserPayload, remember = false): Promise<void> {
		const session = this.#requireSession();
		const issued = remember ? await this.#issueRememberMe(user) : undefined;
		if (!remember) this.#clearRememberMe();
		try {
			await this.#auth.login(user, session, this.#name, this.#state, {
				ctx: this.#ctx,
				rememberMeToken: issued?.token,
			});
		} catch (err) {
			// The token is minted and the cookie sent before the session is
			// seated — upstream's order, and it has to be, because the cookie
			// belongs on the same response.
			//
			// NAMED DEVIATION — upstream does not roll any of this back; it has
			// no need to, because its session write is a map assignment that
			// cannot fail. Here `login()` also fires listeners, any of which
			// can throw, so the window is real.
			//
			// And clearing the cookie is not enough: the token was PERSISTED,
			// and its value reached the wire, where it may have been captured
			// — a proxy log, an already-flushed response. Revoking the row is
			// what makes a failed sign-in leave nothing usable behind.
			if (issued !== undefined) await this.#revokeRememberMe(issued.value);
			throw err;
		}
	}

	/** Undo an issued remember-me: the stored row first, then the cookie. */
	async #revokeRememberMe(value: string): Promise<void> {
		const strategy = strategyOrUndefined(this.#auth, this.#name);
		if (strategy && isRememberMeIssuer(strategy)) {
			// Best-effort: a store that is itself down must not replace the
			// caller's error with its own.
			await strategy.revokeRememberMeToken(value).catch(() => undefined);
		}
		this.#clearRememberMe();
	}

	/**
	 * Mint the token and put it in the browser, or say why it cannot.
	 *
	 * Returns the minted value so a failure further along can revoke it: a
	 * persisted token nobody can reach is still a credential. And the token
	 * object when the guard builds one, for the login event.
	 */
	async #issueRememberMe(
		user: UserPayload,
	): Promise<{ value: string; token?: RememberMeToken }> {
		const strategy = strategyOrUndefined(this.#auth, this.#name);
		if (!strategy || !isRememberMeIssuer(strategy)) {
			throw Object.assign(
				new E_WARDEN_REMEMBER_ME_UNAVAILABLE([
					`Guard '${this.#name}' cannot keep a user signed in: no remember-me tokens are configured.`,
				]),
				{
					help: "Set `rememberMeTokens` on the session guard, or call login(user) without the remember flag.",
				},
			);
		}
		const token =
			typeof strategy.createRememberMeToken === "function"
				? await strategy.createRememberMeToken(user)
				: undefined;
		const value =
			token === undefined
				? await strategy.issueRememberMeToken(user)
				: (token?.value?.release() ?? null);
		if (value === null) {
			throw Object.assign(
				new E_WARDEN_REMEMBER_ME_UNAVAILABLE([
					`Guard '${this.#name}' cannot keep a user signed in: no remember-me tokens are configured.`,
				]),
				{
					help: "Set `rememberMeTokens` on the session guard, or call login(user) without the remember flag.",
				},
			);
		}
		const write = this.#ctx.response.encryptedCookie;
		if (!write) {
			throw Object.assign(
				new E_WARDEN_REMEMBER_ME_UNAVAILABLE([
					"This host cannot write an encrypted cookie, which is where the remember-me token lives.",
				]),
				{
					help: "Use a host whose response exposes encryptedCookie(), or call login(user) without the remember flag.",
				},
			);
		}
		try {
			write.call(
				this.#ctx.response,
				strategy.rememberMeCookieName,
				value,
				rememberMeCookieOptions(strategy),
			);
		} catch (err) {
			// The row exists and the browser will never hold it: a credential
			// nobody can reach is still one, so it does not survive the failure.
			await strategy.revokeRememberMeToken(value).catch(() => undefined);
			throw err;
		}
		return { value, token: token ?? undefined };
	}

	/** Drop whatever remember-me cookie the browser is still holding. */
	#clearRememberMe(): void {
		const strategy = strategyOrUndefined(this.#auth, this.#name);
		if (!strategy || !isRememberMeIssuer(strategy)) return;
		// Cleared on the path and domain it was set on: a browser keys cookies
		// by both, and a clear elsewhere leaves the credential in place.
		const { path, domain } = rememberMeCookieOptions(strategy);
		this.#ctx.response.clearCookie?.call(
			this.#ctx.response,
			strategy.rememberMeCookieName,
			{ path, domain },
		);
	}

	/**
	 * Record that this session completed an MFA step-up, once
	 * `MfaManager.verify()` succeeded — what `@RequireMfa()` requires (session
	 * guards; a JWT carries it as `issueFor(user, guard, { mfa: true })`).
	 */
	markMfaVerified(): void {
		const strategy = strategyOrUndefined(this.#auth, this.#name);
		const mark = strategy
			? Reflect.get(strategy, "markMfaVerified")
			: undefined;
		if (typeof mark !== "function") {
			throw Object.assign(
				new E_WARDEN_INVALID_CONFIG([
					`Guard '${this.#name}' keeps no session to record an MFA step-up in.`,
				]),
				{
					help: "Sign a token with the step-up instead: auth.issueFor(user, guard, { mfa: true }).",
				},
			);
		}
		mark.call(strategy, this.#requireSession());
		const user = this.user;
		if (user) user.mfa = true;
	}

	/**
	 * Log the current user out of this guard (session guards).
	 *
	 * Ends the remember-me credential too, as upstream's session guard does: the
	 * cookie is cleared and the stored token behind it deleted. Leaving either
	 * meant the next request, with an empty session, was signed straight back
	 * in from the cookie.
	 *
	 * The cookie is cleared first and whatever happens next: a store that fails
	 * to delete the row must not leave the browser holding the credential. The
	 * store's error is still thrown, after the session is ended, because a token
	 * row that survived a logout is something the application has to know about.
	 *
	 * NAMED DEVIATION — upstream deletes the row only once the presented secret
	 * matches it and only for the signed-in user. Here the row is deleted from
	 * the identifier the (encrypted) cookie names whatever the secret: a cookie
	 * whose secret no longer matches is one a stolen copy already recycled, and
	 * a logout from the real browser is exactly when that copy must die.
	 */
	async logout(): Promise<void> {
		const session = this.#requireSession();
		const strategy = strategyOrUndefined(this.#auth, this.#name);
		const issuer =
			strategy && isRememberMeIssuer(strategy) ? strategy : undefined;
		const read = this.#ctx.request.encryptedCookie;
		const cookie =
			issuer && read
				? read.call(this.#ctx.request, issuer.rememberMeCookieName)
				: null;
		this.#clearRememberMe();
		let revocation: Promise<void> = Promise.resolve();
		if (issuer && cookie) {
			revocation = issuer.revokeRememberMeToken(cookie);
			// Observed here so a failing store is not an unhandled rejection
			// while the session is being ended; it is rethrown below.
			revocation.catch(() => undefined);
		}
		await this.#auth.logout(session, this.#name, this.#state, {
			ctx: this.#ctx,
			user: this.user,
		});
		await revocation;
	}

	#requireSession(): SessionStore {
		if (!this.#ctx.session) {
			throw new E_WARDEN_NO_SESSION([this.#name]);
		}
		return this.#ctx.session;
	}
}

/**
 * Per-request Authenticator attached as `ctx.auth`. Mirrors AdonisJS's
 * `Authenticator` surface: `authenticate` / `check` / `authenticateUsing` /
 * `getUserOrFail` / `use`, plus the `user` / `isAuthenticated` /
 * `authenticationAttempted` / `authenticatedViaGuard` getters.
 */
export class Authenticator {
	readonly #ctx: WardenContext;
	readonly #auth: AuthManager;
	#user?: UserPayload;
	#viaGuard?: string;
	#attempted = false;
	/** Every guard tried during this request, for `use(name).authenticationAttempted`. */
	readonly #attemptedGuards = new Set<string>();
	readonly #guardCache = new Map<string, GuardAccessor>();

	constructor(ctx: WardenContext, auth: AuthManager) {
		this.#ctx = ctx;
		this.#auth = auth;
	}

	/** The authenticated user, or `undefined` for a guest. */
	get user(): UserPayload | undefined {
		return this.#user;
	}

	/** Whether the request has an authenticated user (AdonisJS name). */
	get isAuthenticated(): boolean {
		return this.#user !== undefined;
	}

	/** Whether `authenticate`/`check`/`authenticateUsing` ran this request. */
	get authenticationAttempted(): boolean {
		return this.#attempted;
	}

	/** Name of the guard that authenticated the request, if any. */
	get authenticatedViaGuard(): string | undefined {
		return this.#viaGuard;
	}

	/** The guard used when none is named (AdonisJS `auth.defaultGuard`). */
	get defaultGuard(): string {
		return this.#auth.defaultStrategyName;
	}

	/** @internal Whether `name` was tried during this request. */
	attemptedVia(name: string): boolean {
		return this.#attemptedGuards.has(name);
	}

	/**
	 * Roles of the authenticated user (Ream reads `ctx.auth.roles ??
	 * ctx.auth.user.roles`). Warden nests them under `user`; this getter mirrors
	 * them at the top level for the host's guard readers.
	 */
	get roles(): string[] | undefined {
		return this.#user?.roles;
	}

	/**
	 * Permissions the authenticated user's PAYLOAD carries (see
	 * {@link Authenticator.roles}). Informational only: a decision goes through
	 * {@link Authenticator.hasPermission}, which consults the rights resolver.
	 */
	get permissions(): string[] | undefined {
		return this.#user?.permissions;
	}

	/**
	 * Whether the authenticated user may do `permission` within `scope`.
	 *
	 * Delegates to {@link AuthManager.hasPermission}: the rights resolver decides
	 * (roles and grants from the store, never the payload's `permissions`), and
	 * the access token the request came with narrows it. A guest holds nothing.
	 *
	 * No upstream shape to mirror: the upstream authenticator has no notion of
	 * permissions. This is how a host's gates reach warden's rights layer
	 * through `ctx.auth` without importing warden.
	 */
	async hasPermission(permission: string, scope?: Scope): Promise<boolean> {
		if (this.#user === undefined) return false;
		return this.#auth.hasPermission(this.#user, permission, scope);
	}

	/**
	 * Whether the authenticated user may do every one of `permissions` within
	 * `scope` — {@link Authenticator.hasPermission} for a list. A guest holds
	 * nothing, not even the empty list.
	 */
	async hasAllPermissions(
		permissions: readonly string[],
		scope?: Scope,
	): Promise<boolean> {
		if (this.#user === undefined) return false;
		return this.#auth.hasAllPermissions(this.#user, permissions, scope);
	}

	/**
	 * Authenticate via the default guard and resolve to the user (AdonisJS
	 * `const user = await auth.authenticate()`). Throws `E_UNAUTHORIZED_ACCESS`
	 * on failure.
	 */
	authenticate(): Promise<UserPayload> {
		return this.authenticateUsing([this.#auth.defaultStrategyName]);
	}

	/**
	 * Like {@link Authenticator.authenticate} but returns a boolean instead of
	 * throwing on a credential rejection. A strategy CRASH / config error still
	 * propagates (a server incident must not be silently swallowed as "guest").
	 */
	async check(): Promise<boolean> {
		try {
			await this.authenticate();
			return this.isAuthenticated;
		} catch (err) {
			if (err instanceof E_UNAUTHORIZED_ACCESS) return false;
			throw err;
		}
	}

	/**
	 * Try the given guards in order and report whether one succeeded, without
	 * throwing (AdonisJS `checkUsing`).
	 *
	 * The non-throwing sibling of {@link authenticateUsing}: `check()` is to
	 * `authenticate()` what this is to it. A handler that wants to branch on
	 * "is anyone signed in through either of these" had to wrap the throwing
	 * form in a try/catch itself.
	 */
	async checkUsing(
		guards?: string[],
		options?: { loginRoute?: string },
	): Promise<boolean> {
		try {
			await this.authenticateUsing(guards, options);
			return this.isAuthenticated;
		} catch (err) {
			// A credential rejection is an answer, not a failure. Anything else
			// — a crashed strategy, a config error — is still a real problem and
			// must not be reported as "not signed in".
			if (err instanceof E_UNAUTHORIZED_ACCESS) return false;
			throw err;
		}
	}

	/**
	 * Authenticate by trying the given guards in order (default: the default
	 * guard). Sets the user on the first success; throws `E_UNAUTHORIZED_ACCESS`
	 * (401, carrying `redirectTo` for session guards) when all reject, or a
	 * `E_WARDEN_AUTH_STRATEGY_ERROR` (500) when every attempted guard crashed.
	 */
	async authenticateUsing(
		guards?: string[],
		options?: { loginRoute?: string },
	): Promise<UserPayload> {
		this.#attempted = true;
		const names =
			guards && guards.length > 0 ? guards : [this.#auth.defaultStrategyName];
		const guardName = names[0] ?? this.#auth.defaultStrategyName;
		// Captured before any guard runs, as upstream does: a remember-me
		// revival rotates the id, and the attempt, its success or its failure
		// all report the id the request came in with, so they correlate.
		const sessionId = this.#ctx.session?.sessionId;
		// Namespaced by the guard's driver, as AdonisJS does: `session_auth:*`,
		// `access_tokens_auth:*`, `basic_auth:*`. An app auditing session logins
		// must not be told about bearer-token traffic under the same name.
		this.#auth.emitAuthEvent(
			`${this.#auth.eventPrefixFor(guardName)}:authentication_attempted`,
			{
				ctx: this.#ctx,
				guardName,
				...this.#sessionFields(guardName, { sessionId }),
			},
		);
		const creds = extractCredentials(this.#ctx, this.#auth);
		// Same rule as the loop above: a session guard is one that verifies from
		// the request context. Matching the literal name meant a guard called
		// `web` never got the login redirect a browser needs.
		const hasSessionStrategy = names.some((name) =>
			isSessionGuard(this.#auth, name),
		);
		const attempt = await tryAuthenticate(this.#auth, names, creds);
		const { attemptCount, crashCount } = attempt;
		let result = attempt.result;
		let viaGuard = attempt.viaGuard;
		// The guards tried, in order, up to the one that answered.
		for (const name of names) {
			this.#attemptedGuards.add(name);
			if (name === viaGuard) break;
		}

		// No credential answered, but the browser may still hold a remember-me
		// cookie — that is what "keep me signed in" means, and nothing read it.
		let rememberMeToken: RememberMeToken | undefined;
		if (!result?.authenticated && hasSessionStrategy) {
			for (const name of names) {
				const revived = await this.use(name).tryRememberMeCookie();
				if (revived) {
					result = { authenticated: true, user: revived.user };
					viaGuard = name;
					rememberMeToken = revived.rememberMeToken;
					break;
				}
			}
		}

		if (result?.authenticated && result.user) {
			this.#user = result.user;
			this.#viaGuard = viaGuard;
			// The guard that actually answered names the event, not the one asked
			// for first.
			const winner = viaGuard ?? guardName;
			// The AdonisJS payload. On the remember-me path, the token is the
			// recycled one; an ordinary session sign-in carries none. An
			// access-tokens sign-in carries the token it was made with.
			this.#auth.emitAuthEvent(
				`${this.#auth.eventPrefixFor(winner)}:authentication_succeeded`,
				{
					ctx: this.#ctx,
					guardName: winner,
					user: result.user,
					...this.#sessionFields(winner, { sessionId, rememberMeToken }),
					...this.#accessTokenFields(winner, result.user),
				},
			);
			return result.user;
		}
		// Every attempted guard crashed → a server-side incident, not a
		// credential rejection. Surface distinctly (mapped to 500 by the caller).
		if (attemptCount > 0 && crashCount === attemptCount) {
			throw new E_WARDEN_AUTH_STRATEGY_ERROR();
		}
		// A Basic guard among those tried: the 401 must carry its challenge,
		// or the browser never asks for credentials (AdonisJS basic_auth does
		// the same).
		const challenge = names
			.map((name) => basicChallengeOf(strategyOrUndefined(this.#auth, name)))
			.find((value) => value !== undefined);
		const failure = new E_UNAUTHORIZED_ACCESS(
			result?.error ?? "Unauthorized access",
			{
				guardDriverName: guardName,
				redirectTo: hasSessionStrategy ? options?.loginRoute : undefined,
				challenge,
			},
		);
		this.#auth.emitAuthEvent(
			`${this.#auth.eventPrefixFor(guardName)}:authentication_failed`,
			{
				ctx: this.#ctx,
				guardName,
				error: failure,
				...this.#sessionFields(guardName, { sessionId }),
			},
		);
		throw failure;
	}

	/**
	 * The fields only the session driver's events carry (AdonisJS
	 * `session_auth:*`): the session id, and on a success the remember-me
	 * token. The other drivers' events have neither.
	 */
	#sessionFields(
		guardName: string,
		fields: {
			sessionId: string | undefined;
			rememberMeToken?: RememberMeToken;
		},
	): Record<string, unknown> {
		return this.#auth.eventPrefixFor(guardName) === "session_auth"
			? fields
			: {};
	}

	/**
	 * The field only the access-tokens driver's success carries (AdonisJS
	 * `access_tokens_auth:authentication_succeeded`): the verified token, so an
	 * audit listener can tell which token made the request. It is the stored
	 * record a verification returns: it holds the hash, never the secret, so a
	 * listener that serializes or logs it does not log the credential.
	 */
	#accessTokenFields(
		guardName: string,
		user: UserPayload,
	): Record<string, unknown> {
		const token = user.currentAccessToken;
		return token !== undefined &&
			this.#auth.eventPrefixFor(guardName) === "access_tokens_auth"
			? { token }
			: {};
	}

	/** Return the authenticated user or throw `E_UNAUTHORIZED_ACCESS`. */
	getUserOrFail(): UserPayload {
		if (!this.#user) {
			throw new E_UNAUTHORIZED_ACCESS(
				'Cannot access authenticated user. Call "ctx.auth.authenticate()" first.',
				{ guardDriverName: this.#viaGuard ?? this.#auth.defaultStrategyName },
			);
		}
		return this.#user;
	}

	/**
	 * Access a named guard (AdonisJS `auth.use('web')`); the default guard when
	 * no name is given. Instances are cached per request.
	 */
	use(name: string = this.#auth.defaultStrategyName): GuardAccessor {
		let accessor = this.#guardCache.get(name);
		if (!accessor) {
			accessor = new GuardAccessor(this.#ctx, this.#auth, name, this);
			this.#guardCache.set(name, accessor);
		}
		return accessor;
	}

	/**
	 * @internal Seed the Authenticator from a result the enforcing middleware
	 * already computed, so `ctx.auth` reflects the authenticated user without a
	 * second verify pass.
	 */
	adopt(result: AuthResult | null, viaGuard: string | undefined): void {
		this.#attempted = true;
		if (viaGuard !== undefined) this.#attemptedGuards.add(viaGuard);
		if (result?.authenticated && result.user) {
			this.#user = result.user;
			this.#viaGuard = viaGuard;
		}
	}
}
