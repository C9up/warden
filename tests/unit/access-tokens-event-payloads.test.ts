/**
 * The `access_tokens_auth:authentication_succeeded` payload, field for field,
 * against `@adonisjs/auth` 10.1.1 (modules/access_tokens_guard/main.js):
 *
 *   authentication_succeeded  { ctx, token, guardName, user }
 *
 * `token` is the verified AccessToken, so an audit listener can tell which
 * token made the request. It must not hand the credential to a listener that
 * serializes or logs the payload.
 */
import { inspect } from "node:util";
import { describe, expect, it } from "vitest";
import {
	AccessToken,
	AccessTokensProvider,
	MemoryAccessTokenStore,
} from "../../src/AccessToken.js";
import { Authenticator } from "../../src/Authenticator.js";
import { AuthManager } from "../../src/AuthManager.js";
import type { WardenContext } from "../../src/middleware.js";
import { ApiKeyStrategy } from "../../src/strategies/ApiKeyStrategy.js";

async function app() {
	const events: Array<{ event: string; data: Record<string, unknown> }> = [];
	const tokens = new AccessTokensProvider({
		store: new MemoryAccessTokenStore(),
	});
	const manager = new AuthManager({
		default: "api",
		guards: {
			api: new ApiKeyStrategy({
				tokens,
				findUser: async (id) => ({ id: String(id), email: "ada@example.com" }),
			}),
		},
	}).setEmitter({
		emit(event: string, data: unknown) {
			if (typeof data !== "object" || data === null) return;
			events.push({ event, data: { ...data } });
		},
	});
	const minted = await tokens.create({ id: "42" }, ["orders:read"], {
		name: "CI deploy key",
	});
	const value = minted.value?.release();
	if (value === undefined) throw new Error("no token value minted");
	const ctx: WardenContext = {
		request: { headers: () => ({ authorization: `Bearer ${value}` }) },
		response: { status: () => undefined, json: () => undefined },
	};
	const payload = (event: string): Record<string, unknown> => {
		const found = events.find((entry) => entry.event === event);
		if (!found) throw new Error(`${event} was never emitted`);
		return found.data;
	};
	return { manager, minted, value, ctx, payload };
}

describe("warden > access_tokens_auth:authentication_succeeded payload", () => {
	it("carries ctx, guardName, user and the verified token", async () => {
		const { manager, minted, ctx, payload } = await app();

		const user = await new Authenticator(ctx, manager).authenticate();

		const data = payload("access_tokens_auth:authentication_succeeded");
		expect(Object.keys(data).sort()).toEqual([
			"ctx",
			"guardName",
			"token",
			"user",
		]);
		expect(data.ctx).toBe(ctx);
		expect(data.guardName).toBe("api");
		expect(data.user).toBe(user);
		// The token the request authenticated with, the one the handler sees.
		expect(data.token).toBeInstanceOf(AccessToken);
		expect(data.token).toBe(user.currentAccessToken);
		expect(data.token).toMatchObject({
			identifier: minted.identifier,
			name: "CI deploy key",
			abilities: ["orders:read"],
		});
	});

	it("does not leak the bearer secret when a listener serializes or logs the token", async () => {
		const { manager, value, ctx, payload } = await app();

		await new Authenticator(ctx, manager).authenticate();

		const { token } = payload("access_tokens_auth:authentication_succeeded");
		expect(token).toBeInstanceOf(AccessToken);
		const secret = value.slice(value.indexOf(".") + 1);
		expect(JSON.stringify(token)).not.toContain(secret);
		expect(inspect(token, { depth: Number.POSITIVE_INFINITY })).not.toContain(
			secret,
		);
	});
});
