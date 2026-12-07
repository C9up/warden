/**
 * The `session_auth:*` payloads, field for field, against `@adonisjs/auth`
 * 10.1.1 (modules/session_guard/main.js):
 *
 *   authentication_attempted  { ctx, guardName, sessionId }
 *   authentication_succeeded  { ctx, guardName, sessionId, user, rememberMeToken }
 *   authentication_failed     { ctx, guardName, error, sessionId }
 *   login_attempted           { ctx, guardName, user }
 *   login_succeeded           { ctx, guardName, sessionId, user, rememberMeToken }
 *   logged_out                { ctx, guardName, user, sessionId }
 *
 * On a remember-me revival, upstream reports the RECYCLED token (10.1.1 fixed
 * it to stop reporting the consumed one); its value is a redacting Secret.
 */
import { describe, expect, it } from "vitest";
import { Authenticator } from "../../src/Authenticator.js";
import { AuthManager } from "../../src/AuthManager.js";
import { E_UNAUTHORIZED_ACCESS } from "../../src/errors.js";
import type { WardenContext } from "../../src/middleware.js";
import {
	decodeTokenValue,
	MemoryRememberMeTokenDriver,
	RememberMeToken,
} from "../../src/RememberMeToken.js";
import { Secret } from "../../src/Secret.js";
import {
	type SessionStore,
	SessionStrategy,
} from "../../src/strategies/SessionStrategy.js";

/** A session whose id changes on every regenerate(), like ream's. */
function rotatingSession(): SessionStore {
	const values = new Map<string, unknown>();
	let generation = 1;
	return {
		get sessionId() {
			return `sess-${generation}`;
		},
		get: (key) => values.get(key),
		put: (key, value) => {
			values.set(key, value);
		},
		forget: (key) => {
			values.delete(key);
		},
		regenerate: () => {
			generation += 1;
		},
	};
}

function app() {
	const events: Array<{ event: string; data: Record<string, unknown> }> = [];
	const tokens = new MemoryRememberMeTokenDriver();
	const strategy = new SessionStrategy({
		findUser: async (id) => ({ id: String(id), email: "ada@example.com" }),
		rememberMeTokens: tokens,
		rememberMeAge: 3600,
	});
	const manager = new AuthManager({
		default: "web",
		guards: { web: strategy },
	}).setEmitter({
		emit(event: string, data: unknown) {
			if (typeof data !== "object" || data === null) return;
			events.push({ event, data: { ...data } });
		},
	});
	const jar = new Map<string, string>();
	const session = rotatingSession();
	const ctx: WardenContext = {
		request: {
			headers: () => ({}),
			encryptedCookie: (name) => jar.get(name) ?? null,
		},
		response: {
			status: () => undefined,
			json: () => undefined,
			encryptedCookie: (name, value) => {
				jar.set(name, value);
			},
			clearCookie: (name) => {
				jar.delete(name);
			},
		},
		session,
	};
	const payload = (event: string): Record<string, unknown> => {
		const found = events.find((entry) => entry.event === event);
		if (!found) throw new Error(`${event} was never emitted`);
		return found.data;
	};
	return { strategy, tokens, manager, jar, session, ctx, payload };
}

describe("warden > session_auth:authentication_succeeded payload", () => {
	it("carries ctx, the session id and the RECYCLED token on a remember-me revival", async () => {
		const { strategy, tokens, manager, jar, ctx, payload } = app();
		const consumed = await strategy.issueRememberMeToken({ id: "42" });
		if (consumed === null) throw new Error("no token minted");
		jar.set("remember_web", consumed);
		const identifier = decodeTokenValue(consumed)?.identifier ?? "";
		const consumedHash = (await tokens.find(identifier))?.hash;

		await new Authenticator(ctx, manager).authenticate();

		const data = payload("session_auth:authentication_succeeded");
		expect(Object.keys(data).sort()).toEqual([
			"ctx",
			"guardName",
			"rememberMeToken",
			"sessionId",
			"user",
		]);
		expect(data.ctx).toBe(ctx);
		expect(data.guardName).toBe("web");
		// The id the request came in with, before the revival rotated it.
		expect(data.sessionId).toBe("sess-1");
		expect(data.user).toMatchObject({ id: "42" });

		const token = data.rememberMeToken;
		if (!(token instanceof RememberMeToken)) throw new Error("no token");
		const recycled = jar.get("remember_web");
		expect(recycled).toBeDefined();
		expect(recycled).not.toBe(consumed);
		// The token now in the browser and in the store, not the spent one.
		expect(token.value?.release()).toBe(recycled);
		expect(token.identifier).toBe(identifier);
		expect(token.tokenableId).toBe("42");
		expect(token.hash).not.toBe(consumedHash);
		expect(token.hash).toBe((await tokens.find(identifier))?.hash);
		const secret = decodeTokenValue(recycled)?.secret ?? "";
		expect(token.verify(new Secret(secret))).toBe(true);
		// A listener that logs the payload does not log the credential.
		expect(JSON.stringify(token)).not.toContain(secret);
		expect(String(token.value)).not.toContain(secret);
	});

	it("leaves rememberMeToken undefined for an ordinary session sign-in", async () => {
		const { strategy, manager, session, ctx, payload } = app();
		for (const [key, value] of Object.entries(
			strategy.authenticateAsClient({ id: "42" }).session ?? {},
		)) {
			session.put(key, value);
		}

		await new Authenticator(ctx, manager).authenticate();

		const data = payload("session_auth:authentication_succeeded");
		expect(data.ctx).toBe(ctx);
		expect(data.sessionId).toBe("sess-1");
		expect(data.user).toMatchObject({ id: "42" });
		expect(data.rememberMeToken).toBeUndefined();
	});
});

describe("warden > the other session_auth payloads", () => {
	it("authentication_attempted and authentication_failed carry ctx and the session id", async () => {
		const { manager, ctx, payload } = app();

		await expect(
			new Authenticator(ctx, manager).authenticate(),
		).rejects.toThrow(E_UNAUTHORIZED_ACCESS);

		expect(payload("session_auth:authentication_attempted")).toEqual({
			ctx,
			guardName: "web",
			sessionId: "sess-1",
		});
		const failed = payload("session_auth:authentication_failed");
		expect(failed.ctx).toBe(ctx);
		expect(failed.sessionId).toBe("sess-1");
		expect(failed.error).toBeInstanceOf(E_UNAUTHORIZED_ACCESS);
	});

	it("login_attempted carries ctx; login_succeeded the new session id and the minted token", async () => {
		const { manager, jar, ctx, payload } = app();
		const user = { id: "42" };

		await new Authenticator(ctx, manager).use("web").login(user, true);

		expect(payload("session_auth:login_attempted")).toEqual({
			ctx,
			guardName: "web",
			user,
		});
		const data = payload("session_auth:login_succeeded");
		expect(data.ctx).toBe(ctx);
		expect(data.user).toBe(user);
		// Read after login() rotated the id, as upstream reports it.
		expect(data.sessionId).toBe("sess-2");
		const token = data.rememberMeToken;
		if (!(token instanceof RememberMeToken)) throw new Error("no token");
		expect(token.value?.release()).toBe(jar.get("remember_web"));
	});

	it("login_succeeded carries no token without the remember flag", async () => {
		const { manager, ctx, payload } = app();

		await new Authenticator(ctx, manager).use("web").login({ id: "42" });

		const data = payload("session_auth:login_succeeded");
		expect(data.sessionId).toBe("sess-2");
		expect(data.rememberMeToken).toBeUndefined();
	});

	it("logged_out carries ctx, the signed-out user and the ended session's id", async () => {
		const { strategy, manager, session, ctx, payload } = app();
		for (const [key, value] of Object.entries(
			strategy.authenticateAsClient({ id: "42" }).session ?? {},
		)) {
			session.put(key, value);
		}
		const auth = new Authenticator(ctx, manager);
		await auth.authenticate();

		await auth.use("web").logout();

		expect(payload("session_auth:logged_out")).toEqual({
			ctx,
			guardName: "web",
			user: expect.objectContaining({ id: "42" }),
			sessionId: "sess-1",
		});
	});
});
