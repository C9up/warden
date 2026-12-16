/**
 * WebauthnProvider — full registration + authentication ceremonies driven by a
 * fake authenticator built in-test from a real Node EC P-256 keypair. Node's
 * `crypto.sign` is the independent oracle: it proves the in-house CBOR decoder,
 * authenticator-data parser, COSE→key conversion and signature verification all
 * interoperate, with no third-party WebAuthn library involved.
 */
import {
	createHash,
	sign as cryptoSign,
	generateKeyPairSync,
	type KeyObject,
	randomBytes,
} from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import {
	type AuthenticationResponseJSON,
	MemoryWebauthnChallengeStore,
	MemoryWebauthnCredentialStore,
	type RegistrationResponseJSON,
	type StoredPasskey,
	type WebauthnCredentialStore,
	WebauthnProvider,
} from "../../src/mfa/WebauthnProvider.js";

const RP_ID = "fluveo.ch";
const ORIGIN = "https://fluveo.ch";

function b64url(b: Buffer): string {
	return b.toString("base64url");
}
function sha256(b: Buffer): Buffer {
	return createHash("sha256").update(b).digest();
}

// ── minimal CBOR encoder (test oracle, independent of the decoder) ──
function head(major: number, n: number): Buffer {
	if (n < 24) return Buffer.from([(major << 5) | n]);
	if (n < 256) return Buffer.from([(major << 5) | 24, n]);
	if (n < 65536) {
		const b = Buffer.alloc(3);
		b[0] = (major << 5) | 25;
		b.writeUInt16BE(n, 1);
		return b;
	}
	const b = Buffer.alloc(5);
	b[0] = (major << 5) | 26;
	b.writeUInt32BE(n, 1);
	return b;
}
function cInt(n: number): Buffer {
	return n < 0 ? head(1, -1 - n) : head(0, n);
}
function cBytes(b: Buffer): Buffer {
	return Buffer.concat([head(2, b.length), b]);
}
function cText(s: string): Buffer {
	const u = Buffer.from(s, "utf8");
	return Buffer.concat([head(3, u.length), u]);
}
function cMap(entries: Array<[number | string, Buffer]>): Buffer {
	const body = entries.map(([k, v]) =>
		Buffer.concat([typeof k === "number" ? cInt(k) : cText(k), v]),
	);
	return Buffer.concat([head(5, entries.length), ...body]);
}

/** A fake authenticator backed by a real EC P-256 keypair. */
class FakeAuthenticator {
	readonly credentialId: Buffer;
	/** Bytes appended to every authenticator data (extensions or garbage). */
	authDataSuffix: Buffer = Buffer.alloc(0);
	private readonly privateKey: KeyObject;
	private readonly coseKey: Buffer;

	/**
	 * @param credentialId Forced credential id. With `attestation: "none"` the
	 *   authenticator data is attacker-chosen, so an attacker's own key can
	 *   claim any id it has seen in an `allowCredentials` list.
	 */
	constructor(credentialId: Buffer = randomBytes(16)) {
		this.credentialId = credentialId;
		const { publicKey, privateKey } = generateKeyPairSync("ec", {
			namedCurve: "P-256",
		});
		this.privateKey = privateKey;
		const jwk = publicKey.export({ format: "jwk" });
		const x = Buffer.from(String(jwk.x), "base64url");
		const y = Buffer.from(String(jwk.y), "base64url");
		this.coseKey = cMap([
			[1, cInt(2)], // kty: EC2
			[3, cInt(-7)], // alg: ES256
			[-1, cInt(1)], // crv: P-256
			[-2, cBytes(x)],
			[-3, cBytes(y)],
		]);
	}

	private authData(
		flags: number,
		signCount: number,
		withCred: boolean,
	): Buffer {
		const parts = [
			sha256(Buffer.from(RP_ID, "utf8")),
			Buffer.from([flags]),
			(() => {
				const c = Buffer.alloc(4);
				c.writeUInt32BE(signCount);
				return c;
			})(),
		];
		if (withCred) {
			const credLen = Buffer.alloc(2);
			credLen.writeUInt16BE(this.credentialId.length);
			parts.push(
				Buffer.alloc(16), // aaguid
				credLen,
				this.credentialId,
				this.coseKey,
			);
		}
		parts.push(this.authDataSuffix);
		return Buffer.concat(parts);
	}

	register(
		challenge: string,
		origin = ORIGIN,
		attestation: { fmt: string; attStmt: Buffer; flags: number } = {
			fmt: "none",
			attStmt: cMap([]),
			flags: 0x45,
		},
	): RegistrationResponseJSON {
		const clientData = b64url(
			Buffer.from(
				JSON.stringify({ type: "webauthn.create", challenge, origin }),
				"utf8",
			),
		);
		// default flags: UP | UV | AT
		const authData = this.authData(attestation.flags, 0, true);
		const attestationObject = cMap([
			["fmt", cText(attestation.fmt)],
			["attStmt", attestation.attStmt],
			["authData", cBytes(authData)],
		]);
		const id = b64url(this.credentialId);
		return {
			id,
			rawId: id,
			type: "public-key",
			response: {
				clientDataJSON: clientData,
				attestationObject: b64url(attestationObject),
				transports: ["internal"],
			},
		};
	}

	authenticate(
		challenge: string,
		signCount: number,
		origin = ORIGIN,
		flags = 0x05,
		extraClientData: Record<string, unknown> = {},
	): AuthenticationResponseJSON {
		const clientDataRaw = Buffer.from(
			JSON.stringify({
				type: "webauthn.get",
				challenge,
				origin,
				...extraClientData,
			}),
			"utf8",
		);
		// flags default UP | UV (no attested credential data on assertion);
		// callers pass 0x01 (UP only) to exercise the required-UV rejection.
		const authData = this.authData(flags, signCount, false);
		const signedData = Buffer.concat([authData, sha256(clientDataRaw)]);
		const signature = cryptoSign("sha256", signedData, this.privateKey);
		const id = b64url(this.credentialId);
		return {
			id,
			rawId: id,
			type: "public-key",
			response: {
				clientDataJSON: b64url(clientDataRaw),
				authenticatorData: b64url(authData),
				signature: b64url(signature),
			},
		};
	}
}

function provider(
	over: {
		challengeStore?: MemoryWebauthnChallengeStore;
		credentialStore?: WebauthnCredentialStore;
	} = {},
): WebauthnProvider {
	return new WebauthnProvider({
		rpName: "Fluveo",
		rpID: RP_ID,
		origin: ORIGIN,
		...over,
	});
}

const USER = { id: "user-1", name: "k@c9up.com" };

describe("warden > WebauthnProvider — options", () => {
	it("emits registration options with a challenge, rp id and algorithms", async () => {
		const { options, state } = await provider().startRegistration(USER);
		expect(options.rp.id).toBe(RP_ID);
		expect(options.challenge).toMatch(/^[A-Za-z0-9_-]+$/);
		expect(options.pubKeyCredParams.map((p) => p.alg)).toContain(-7);
		expect(options.attestation).toBe("none");
		expect(state).toMatch(/^[0-9a-f]{32}$/);
	});

	it("scopes authentication options to a user's credentials", async () => {
		const p = provider();
		const auth = new FakeAuthenticator();
		const reg = await p.startRegistration(USER);
		await p.finishRegistration(
			reg.state,
			USER.id,
			auth.register(reg.options.challenge),
		);

		const { options } = await p.startAuthentication(USER.id);
		expect(options.allowCredentials).toHaveLength(1);
		expect(options.allowCredentials?.[0]?.id).toBe(b64url(auth.credentialId));
	});
});

describe("warden > WebauthnProvider — registration", () => {
	it("registers a passkey end-to-end", async () => {
		const p = provider();
		const auth = new FakeAuthenticator();
		const { options, state } = await p.startRegistration(USER);
		const res = await p.finishRegistration(
			state,
			USER.id,
			auth.register(options.challenge),
		);
		expect(res.verified).toBe(true);
	});

	it("rejects a response from the wrong origin", async () => {
		const p = provider();
		const auth = new FakeAuthenticator();
		const { options, state } = await p.startRegistration(USER);
		const res = await p.finishRegistration(
			state,
			USER.id,
			auth.register(options.challenge, "https://evil.example"),
		);
		expect(res.verified).toBe(false);
	});

	it("rejects a tampered challenge", async () => {
		const p = provider();
		const auth = new FakeAuthenticator();
		const { state } = await p.startRegistration(USER);
		const res = await p.finishRegistration(
			state,
			USER.id,
			auth.register(b64url(randomBytes(32))),
		);
		expect(res.verified).toBe(false);
	});

	it("rejects an unknown ceremony state", async () => {
		const p = provider();
		const auth = new FakeAuthenticator();
		const res = await p.finishRegistration(
			"deadbeef",
			USER.id,
			auth.register("whatever"),
		);
		expect(res.verified).toBe(false);
	});
});

describe("warden > WebauthnProvider — authentication", () => {
	async function enroll(
		over: { credentialStore?: WebauthnCredentialStore } = {},
	): Promise<{
		p: WebauthnProvider;
		auth: FakeAuthenticator;
	}> {
		const p = provider(over);
		const auth = new FakeAuthenticator();
		const reg = await p.startRegistration(USER);
		await p.finishRegistration(
			reg.state,
			USER.id,
			auth.register(reg.options.challenge),
		);
		return { p, auth };
	}

	it("verifies a valid assertion and returns the user id", async () => {
		const { p, auth } = await enroll();
		const { options, state } = await p.startAuthentication(USER.id);
		const res = await p.finishAuthentication(
			state,
			auth.authenticate(options.challenge, 1),
		);
		expect(res).toEqual({
			verified: true,
			userId: USER.id,
			userVerified: true,
			credentialDeviceType: "singleDevice",
			credentialBackedUp: false,
		});
	});

	it("rejects a forged signature", async () => {
		const { p, auth } = await enroll();
		const { options, state } = await p.startAuthentication(USER.id);
		const assertion = auth.authenticate(options.challenge, 1);
		// Flip a byte in the signature.
		const sig = Buffer.from(assertion.response.signature, "base64url");
		sig.writeUInt8(sig.readUInt8(sig.length - 1) ^ 0xff, sig.length - 1);
		assertion.response.signature = sig.toString("base64url");
		const res = await p.finishAuthentication(state, assertion);
		expect(res.verified).toBe(false);
	});

	it("rejects an unknown credential", async () => {
		const { p } = await enroll();
		const stranger = new FakeAuthenticator();
		const { options, state } = await p.startAuthentication(USER.id);
		const res = await p.finishAuthentication(
			state,
			stranger.authenticate(options.challenge, 1),
		);
		expect(res.verified).toBe(false);
	});

	it("rejects a cloned authenticator (counter does not advance)", async () => {
		const { p, auth } = await enroll();
		// First sign-in advances the counter to 5.
		const a1 = await p.startAuthentication(USER.id);
		expect(
			(
				await p.finishAuthentication(
					a1.state,
					auth.authenticate(a1.options.challenge, 5),
				)
			).verified,
		).toBe(true);
		// A replay/clone re-using counter 5 must be refused.
		const a2 = await p.startAuthentication(USER.id);
		const res = await p.finishAuthentication(
			a2.state,
			auth.authenticate(a2.options.challenge, 5),
		);
		expect(res.verified).toBe(false);
	});

	it("refuses a counter that goes BACK to zero", async () => {
		// The spec guards the comparison with an OR: run it when EITHER counter
		// is nonzero. Exempting a zero only on the incoming side let a clone
		// that always reports 0 sail past a credential sitting at 42 — and then
		// write 0 back, which is worse than letting it in once: it erases the
		// stored counter and disarms the clone detection for every assertion
		// after it.
		//
		// The store records what the provider ASKS it to write, so the refusal
		// can be pinned on the ceremony step rather than on the store's own
		// defence in depth.
		const writes: Array<{ expected: number; next: number }> = [];
		const credentialStore = new MemoryWebauthnCredentialStore();
		const recording: WebauthnCredentialStore = {
			save: (passkey) => credentialStore.save(passkey),
			findById: (id) => credentialStore.findById(id),
			findByUser: (userId) => credentialStore.findByUser(userId),
			advanceCounter: (id, expected, next) => {
				writes.push({ expected, next });
				return credentialStore.advanceCounter(id, expected, next);
			},
			claimUserHandle: (userId, candidate) =>
				credentialStore.claimUserHandle(userId, candidate),
		};
		const { p, auth } = await enroll({ credentialStore: recording });
		const a1 = await p.startAuthentication(USER.id);
		expect(
			(
				await p.finishAuthentication(
					a1.state,
					auth.authenticate(a1.options.challenge, 42),
				)
			).verified,
		).toBe(true);

		writes.length = 0;

		const a2 = await p.startAuthentication(USER.id);
		const res = await p.finishAuthentication(
			a2.state,
			auth.authenticate(a2.options.challenge, 0),
		);
		expect(res.verified).toBe(false);

		// The provider must refuse it ITSELF, not lean on the store noticing.
		// An application's SQL or Redis store is written against the contract;
		// the ceremony step is the relying party's, and the spec puts it here.
		expect(writes).toEqual([]);

		// And the stored counter is untouched, so the next legitimate assertion
		// still has something to advance from.
		const a3 = await p.startAuthentication(USER.id);
		expect(
			(
				await p.finishAuthentication(
					a3.state,
					auth.authenticate(a3.options.challenge, 43),
				)
			).verified,
		).toBe(true);
	});

	it("MemoryWebauthnCredentialStore refuses to write a counter backwards", async () => {
		// The contract says this method ADVANCES, and the reference
		// implementation is what an application copies. A store that writes
		// whatever it is handed turns one bad decision upstream into a counter
		// that is disarmed from then on.
		const store = new MemoryWebauthnCredentialStore();
		await store.save({
			id: "cred-1",
			userId: "u1",
			publicKey: "pk",
			alg: -7,
			counter: 42,
			transports: [],
		});

		expect(await store.advanceCounter("cred-1", 42, 0)).toBe(false);
		expect((await store.findById("cred-1"))?.counter).toBe(42);
		expect(await store.advanceCounter("cred-1", 42, 43)).toBe(true);
	});

	it("still accepts an authenticator that always reports zero", async () => {
		// Many platform passkeys never implement the counter. Both sides zero is
		// the case the OR deliberately lets through.
		const { p, auth } = await enroll();
		for (const _ of [1, 2]) {
			const a = await p.startAuthentication(USER.id);
			expect(
				(
					await p.finishAuthentication(
						a.state,
						auth.authenticate(a.options.challenge, 0),
					)
				).verified,
			).toBe(true);
		}
	});
});

describe("warden > WebauthnProvider — challenge TTL", () => {
	it("MemoryWebauthnChallengeStore refuses an expired challenge", async () => {
		vi.useFakeTimers();
		try {
			const store = new MemoryWebauthnChallengeStore(1000);
			await store.save("s1", {
				kind: "authentication",
				challenge: "chal-1",
				userId: "u1",
			});
			vi.advanceTimersByTime(1001);
			expect(await store.take("s1")).toBeNull();

			// A fresh ceremony within the TTL is still returned once, identity
			// included — that is what binds the passkey to who started it.
			await store.save("s2", {
				kind: "authentication",
				challenge: "chal-2",
				userId: "u2",
			});
			expect(await store.take("s2")).toEqual({
				kind: "authentication",
				challenge: "chal-2",
				userId: "u2",
			});
			expect(await store.take("s2")).toBeNull(); // single-use
		} finally {
			vi.useRealTimers();
		}
	});
});

describe("warden > WebauthnProvider — required user verification", () => {
	it("rejects a UP-only assertion but accepts a UV assertion", async () => {
		const p = new WebauthnProvider({
			rpName: "Fluveo",
			rpID: RP_ID,
			origin: ORIGIN,
			userVerification: "required",
		});
		const auth = new FakeAuthenticator();
		const reg = await p.startRegistration(USER);
		await p.finishRegistration(
			reg.state,
			USER.id,
			auth.register(reg.options.challenge),
		);

		// The ceremony options must actually request required UV.
		const a1 = await p.startAuthentication(USER.id);
		expect(a1.options.userVerification).toBe("required");

		// A user-presence-only assertion (flags 0x01, no UV) is rejected.
		const upOnly = await p.finishAuthentication(
			a1.state,
			auth.authenticate(a1.options.challenge, 1, ORIGIN, 0x01),
		);
		expect(upOnly.verified).toBe(false);

		// A UV assertion (flags 0x05) is accepted.
		const a2 = await p.startAuthentication(USER.id);
		const withUv = await p.finishAuthentication(
			a2.state,
			auth.authenticate(a2.options.challenge, 2, ORIGIN, 0x05),
		);
		expect(withUv.verified).toBe(true);
	});
});

/**
 * A usernameless sign-in is the whole login, so it needs user verification.
 *
 * With the default `"preferred"` the UV flag was read only under `"required"`,
 * so a usernameless sign-in passed on a presence touch alone (a stolen
 * security key was a login), and neither finish method said whether UV had
 * happened, so the caller could not enforce it either.
 */
describe("warden > WebAuthn user verification is reported and required for usernameless sign-in", () => {
	async function enrolled(): Promise<{
		p: WebauthnProvider;
		auth: FakeAuthenticator;
	}> {
		const p = provider();
		const auth = new FakeAuthenticator();
		const reg = await p.startRegistration(USER);
		await p.finishRegistration(
			reg.state,
			USER.id,
			auth.register(reg.options.challenge),
		);
		return { p, auth };
	}

	it("refuses a presence-only usernameless sign-in under the default config", async () => {
		const { p, auth } = await enrolled();
		const { options, state } = await p.startAuthentication();
		expect(options.userVerification).toBe("required");

		const res = await p.finishAuthentication(
			state,
			auth.authenticate(options.challenge, 1, ORIGIN, 0x01),
		);

		expect(res.verified).toBe(false);
	});

	it("accepts a usernameless sign-in with UV and reports it", async () => {
		const { p, auth } = await enrolled();
		const { options, state } = await p.startAuthentication();

		const res = await p.finishAuthentication(
			state,
			auth.authenticate(options.challenge, 1, ORIGIN, 0x05),
		);

		expect(res).toMatchObject({
			verified: true,
			userId: USER.id,
			userVerified: true,
		});
	});

	it("reports a presence-only second factor so the caller can decide", async () => {
		const { p, auth } = await enrolled();
		const { options, state } = await p.startAuthentication(USER.id);
		expect(options.userVerification).toBe("preferred");

		const res = await p.finishAuthentication(
			state,
			auth.authenticate(options.challenge, 1, ORIGIN, 0x01),
		);

		expect(res).toMatchObject({ verified: true, userVerified: false });
	});

	it("reports the backup flags of a synced passkey", async () => {
		const { p, auth } = await enrolled();
		const { options, state } = await p.startAuthentication(USER.id);

		const res = await p.finishAuthentication(
			state,
			// UP | UV | BE | BS
			auth.authenticate(options.challenge, 1, ORIGIN, 0x1d),
		);

		expect(res).toMatchObject({
			verified: true,
			credentialDeviceType: "multiDevice",
			credentialBackedUp: true,
		});
	});

	it("refuses a credential backed up but not backup-eligible", async () => {
		const { p, auth } = await enrolled();
		const { options, state } = await p.startAuthentication(USER.id);

		const res = await p.finishAuthentication(
			state,
			// UP | UV | BS, BE unset
			auth.authenticate(options.challenge, 1, ORIGIN, 0x15),
		);

		expect(res.verified).toBe(false);
	});

	it("reports user verification on registration", async () => {
		const p = provider();
		const auth = new FakeAuthenticator();
		const { options, state } = await p.startRegistration(USER);

		const res = await p.finishRegistration(
			state,
			USER.id,
			auth.register(options.challenge),
		);

		expect(res).toEqual({
			verified: true,
			userVerified: true,
			credentialDeviceType: "singleDevice",
			credentialBackedUp: false,
		});
	});
});

/**
 * A ceremony made inside a frame a foreign site embeds is not a sign-in here.
 *
 * Only `origin` was read, so a response with `crossOrigin: true` and a
 * `topOrigin` of any site passed: that site could frame the sign-in and have
 * the user complete it on its page.
 */
describe("warden > WebAuthn crossOrigin / topOrigin", () => {
	async function enrolled(
		topOrigin?: string,
	): Promise<{ p: WebauthnProvider; auth: FakeAuthenticator }> {
		const p = new WebauthnProvider({
			rpName: "Fluveo",
			rpID: RP_ID,
			origin: ORIGIN,
			topOrigin,
		});
		const auth = new FakeAuthenticator();
		const reg = await p.startRegistration(USER);
		await p.finishRegistration(
			reg.state,
			USER.id,
			auth.register(reg.options.challenge),
		);
		return { p, auth };
	}

	it("refuses a cross-origin assertion embedded by a foreign site", async () => {
		const { p, auth } = await enrolled();
		const { options, state } = await p.startAuthentication(USER.id);

		const res = await p.finishAuthentication(
			state,
			auth.authenticate(options.challenge, 1, ORIGIN, 0x05, {
				crossOrigin: true,
				topOrigin: "https://evil.example",
			}),
		);

		expect(res.verified).toBe(false);
	});

	it("refuses a topOrigin on a response that is not cross-origin", async () => {
		const { p, auth } = await enrolled("https://partner.example");
		const { options, state } = await p.startAuthentication(USER.id);

		const res = await p.finishAuthentication(
			state,
			auth.authenticate(options.challenge, 1, ORIGIN, 0x05, {
				crossOrigin: false,
				topOrigin: "https://partner.example",
			}),
		);

		expect(res.verified).toBe(false);
	});

	it("accepts a cross-origin assertion from an allowed top origin", async () => {
		const { p, auth } = await enrolled("https://partner.example");
		const { options, state } = await p.startAuthentication(USER.id);

		const res = await p.finishAuthentication(
			state,
			auth.authenticate(options.challenge, 1, ORIGIN, 0x05, {
				crossOrigin: true,
				topOrigin: "https://partner.example",
			}),
		);

		expect(res.verified).toBe(true);
	});

	it("still accepts a same-origin assertion that says crossOrigin false", async () => {
		const { p, auth } = await enrolled();
		const { options, state } = await p.startAuthentication(USER.id);

		const res = await p.finishAuthentication(
			state,
			auth.authenticate(options.challenge, 1, ORIGIN, 0x05, {
				crossOrigin: false,
			}),
		);

		expect(res.verified).toBe(true);
	});
});

/**
 * The response is parsed as strictly as the spec and @simplewebauthn/server.
 *
 * Leftover authenticator-data bytes, a credential id over 1023 bytes, an
 * envelope whose id is not its rawId or whose type is not "public-key", and an
 * attestation "none" carrying a statement all passed: none of them is a
 * signature bypass, but each was a malformed authenticator answer accepted
 * silently, and the long id was stored and listed back forever.
 */
describe("warden > WebAuthn response strictness", () => {
	async function enrolled(): Promise<{
		p: WebauthnProvider;
		auth: FakeAuthenticator;
	}> {
		const p = provider();
		const auth = new FakeAuthenticator();
		const reg = await p.startRegistration(USER);
		await p.finishRegistration(
			reg.state,
			USER.id,
			auth.register(reg.options.challenge),
		);
		return { p, auth };
	}

	async function register(
		auth: FakeAuthenticator,
		attestation?: { fmt: string; attStmt: Buffer; flags: number },
	): Promise<{ verified: boolean; stored: number }> {
		const credentials = new MemoryWebauthnCredentialStore();
		const p = provider({ credentialStore: credentials });
		const { options, state } = await p.startRegistration(USER);
		const res = await p.finishRegistration(
			state,
			USER.id,
			auth.register(options.challenge, ORIGIN, attestation),
		);
		return {
			verified: res.verified,
			stored: (await credentials.findByUser(USER.id)).length,
		};
	}

	it("refuses an assertion whose authenticator data has leftover bytes", async () => {
		const { p, auth } = await enrolled();
		const { options, state } = await p.startAuthentication(USER.id);
		auth.authDataSuffix = Buffer.from("garbage-garbage");

		const res = await p.finishAuthentication(
			state,
			auth.authenticate(options.challenge, 1),
		);

		expect(res.verified).toBe(false);
	});

	it("refuses registration data with bytes after the COSE key", async () => {
		const auth = new FakeAuthenticator();
		auth.authDataSuffix = Buffer.from("xxxxxxxx");

		expect(await register(auth)).toEqual({ verified: false, stored: 0 });
	});

	it("accepts an assertion that carries a well-formed extensions map", async () => {
		const { p, auth } = await enrolled();
		const { options, state } = await p.startAuthentication(USER.id);
		auth.authDataSuffix = cMap([["credProps", cMap([])]]);

		const res = await p.finishAuthentication(
			state,
			// UP | UV | ED
			auth.authenticate(options.challenge, 1, ORIGIN, 0x85),
		);

		expect(res.verified).toBe(true);
	});

	it("refuses an envelope whose rawId is not its id", async () => {
		const { p, auth } = await enrolled();
		const { options, state } = await p.startAuthentication(USER.id);

		const res = await p.finishAuthentication(state, {
			...auth.authenticate(options.challenge, 1),
			rawId: "AAAA",
		});

		expect(res.verified).toBe(false);
	});

	it("refuses an envelope whose type is not public-key", async () => {
		const { p, auth } = await enrolled();
		const { options, state } = await p.startAuthentication(USER.id);
		// The body is client JSON: the declared type does not hold at run time.
		const response = auth.authenticate(options.challenge, 1);
		Reflect.set(response, "type", "nonsense");

		const res = await p.finishAuthentication(state, response);

		expect(res.verified).toBe(false);
	});

	it("refuses a credential id longer than 1023 bytes", async () => {
		expect(await register(new FakeAuthenticator(randomBytes(2000)))).toEqual({
			verified: false,
			stored: 0,
		});
	});

	it("still registers a credential id of exactly 1023 bytes", async () => {
		expect(await register(new FakeAuthenticator(randomBytes(1023)))).toEqual({
			verified: true,
			stored: 1,
		});
	});

	it('refuses fmt "none" with a non-empty attestation statement', async () => {
		const res = await register(new FakeAuthenticator(), {
			fmt: "none",
			attStmt: cMap([["sig", cBytes(Buffer.from("junk"))]]),
			flags: 0x45,
		});

		expect(res).toEqual({ verified: false, stored: 0 });
	});

	it("refuses an attestation format outside the WebAuthn registry", async () => {
		const res = await register(new FakeAuthenticator(), {
			fmt: "made-up",
			attStmt: cMap([]),
			flags: 0x45,
		});

		expect(res).toEqual({ verified: false, stored: 0 });
	});
});

/**
 * The user handle is opaque, bounded and stable per account.
 *
 * It was the raw user id in UTF-8: an e-mail id put the address on every
 * authenticator (returned as userHandle to whoever holds the device), and an
 * id over 64 bytes made the browser refuse the ceremony with no server error.
 */
describe("warden > WebAuthn user handle", () => {
	const EMAIL_ID = `${"x".repeat(80)}@example.com`;

	it("is random bytes, at most 64, that do not carry the user id", async () => {
		const { options } = await provider().startRegistration({
			id: EMAIL_ID,
			name: EMAIL_ID,
		});
		const handle = Buffer.from(options.user.id, "base64url");

		expect(handle.length).toBeGreaterThanOrEqual(16);
		expect(handle.length).toBeLessThanOrEqual(64);
		expect(handle.toString("utf8")).not.toContain("example.com");
	});

	// Reading the handle off a stored passkey left it unset until the first
	// registration finished: two ceremonies started for an account with no
	// passkey (two tabs, or two replicas on one store) each minted their own,
	// and both registrations succeeded under different handles.
	it("is fixed for the account by its first ceremony, before any registration finishes", async () => {
		const credentials = new MemoryWebauthnCredentialStore();
		const tabA = provider({ credentialStore: credentials });
		const tabB = provider({ credentialStore: credentials });
		const [a, b] = await Promise.all([
			tabA.startRegistration(USER),
			tabB.startRegistration(USER),
		]);
		const [ra, rb] = await Promise.all([
			tabA.finishRegistration(
				a.state,
				USER.id,
				new FakeAuthenticator().register(a.options.challenge),
			),
			tabB.finishRegistration(
				b.state,
				USER.id,
				new FakeAuthenticator().register(b.options.challenge),
			),
		]);

		expect(ra.verified).toBe(true);
		expect(rb.verified).toBe(true);
		expect(await credentials.findByUser(USER.id)).toHaveLength(2);
		expect(b.options.user.id).toBe(a.options.user.id);
		const later = await tabA.startRegistration(USER);
		expect(later.options.user.id).toBe(a.options.user.id);
	});

	it("is refused at boot from a store that cannot fix it", () => {
		const memory = new MemoryWebauthnCredentialStore();
		const legacy = {
			save: (passkey: StoredPasskey) => memory.save(passkey),
			findById: (id: string) => memory.findById(id),
			findByUser: (userId: string) => memory.findByUser(userId),
			advanceCounter: (id: string, expected: number, next: number) =>
				memory.advanceCounter(id, expected, next),
		};

		expect(() =>
			Reflect.construct(WebauthnProvider, [
				{
					rpName: "Fluveo",
					rpID: RP_ID,
					origin: ORIGIN,
					credentialStore: legacy,
				},
			]),
		).toThrow(/claimUserHandle/);
	});

	it("differs between accounts", async () => {
		const p = provider();
		const a = await p.startRegistration({ id: "a", name: "a" });
		const b = await p.startRegistration({ id: "b", name: "b" });

		expect(a.options.user.id).not.toBe(b.options.user.id);
	});
});

/**
 * A ceremony belongs to the user who started it.
 *
 * The store kept only `state -> challenge`, so `finishRegistration(state,
 * userId, …)` accepted whatever id the caller produced and registered the
 * passkey under it. An integration reading that id back from the request, or a
 * session that changed between the two steps, attached a valid credential to
 * the wrong account — a working login on someone else's identity, with nothing
 * to show for it.
 */
describe("warden > binding a WebAuthn ceremony to its user", () => {
	it("carries the identity alongside the challenge", async () => {
		const store = new MemoryWebauthnChallengeStore();
		await store.save("s", {
			kind: "registration",
			challenge: "c",
			userId: "alice",
		});

		expect(await store.take("s")).toEqual({
			kind: "registration",
			challenge: "c",
			userId: "alice",
		});
	});

	it("refuses a registration finished for a DIFFERENT user", async () => {
		// The response is genuine — the same one that registers successfully
		// below — so the only thing refusing it is the identity check.
		const p = provider();
		const auth = new FakeAuthenticator();
		const { options, state } = await p.startRegistration(USER);

		const res = await p.finishRegistration(
			state,
			"mallory",
			auth.register(options.challenge),
		);

		expect(res.verified).toBe(false);
	});

	it("still registers for the user who started it", async () => {
		// The guard must not refuse the legitimate case it exists to protect.
		const p = provider();
		const auth = new FakeAuthenticator();
		const { options, state } = await p.startRegistration(USER);

		const res = await p.finishRegistration(
			state,
			USER.id,
			auth.register(options.challenge),
		);

		expect(res.verified).toBe(true);
	});

	it("consumes the ceremony even when it refuses", async () => {
		// A refusal must not leave the state replayable with the right id.
		const challenges = new MemoryWebauthnChallengeStore();
		const p = provider({ challengeStore: challenges });
		const auth = new FakeAuthenticator();
		const { options, state } = await p.startRegistration(USER);
		await p.finishRegistration(
			state,
			"mallory",
			auth.register(options.challenge),
		);

		expect(await challenges.take(state)).toBeNull();
	});
});

/**
 * A ceremony state completes only the ceremony that minted it.
 *
 * The store kept `{ challenge, userId? }` and nothing said which of the two
 * ceremonies had started it; the `type` in clientDataJSON is written by the
 * client, so it proves nothing. A usernameless authentication state (no user)
 * completed a registration for ANY userId, putting an attacker's key on the
 * victim's account, and a second-factor state started for alice enrolled a new
 * passkey for her.
 */
describe("warden > a WebAuthn ceremony state completes only its own kind", () => {
	it("refuses a usernameless authentication state handed to finishRegistration", async () => {
		const credentials = new MemoryWebauthnCredentialStore();
		const p = provider({ credentialStore: credentials });
		const attacker = new FakeAuthenticator();
		const { options, state } = await p.startAuthentication();

		const res = await p.finishRegistration(
			state,
			"victim",
			attacker.register(options.challenge),
		);

		expect(res.verified).toBe(false);
		expect(await credentials.findByUser("victim")).toHaveLength(0);
	});

	it("refuses an authentication state started for the same user", async () => {
		const credentials = new MemoryWebauthnCredentialStore();
		const p = provider({ credentialStore: credentials });
		const owner = new FakeAuthenticator();
		const reg = await p.startRegistration(USER);
		await p.finishRegistration(
			reg.state,
			USER.id,
			owner.register(reg.options.challenge),
		);
		const other = new FakeAuthenticator();
		const { options, state } = await p.startAuthentication(USER.id);

		const res = await p.finishRegistration(
			state,
			USER.id,
			other.register(options.challenge),
		);

		expect(res.verified).toBe(false);
		expect(await credentials.findByUser(USER.id)).toHaveLength(1);
	});

	it("refuses a registration state handed to finishAuthentication", async () => {
		const p = provider();
		const auth = new FakeAuthenticator();
		const reg = await p.startRegistration(USER);
		await p.finishRegistration(
			reg.state,
			USER.id,
			auth.register(reg.options.challenge),
		);
		const { options, state } = await p.startRegistration(USER);

		const res = await p.finishAuthentication(
			state,
			auth.authenticate(options.challenge, 1),
		);

		expect(res.verified).toBe(false);
	});
});

/**
 * A credential id belongs to the first account that registered it.
 *
 * With `attestation: "none"` the authenticator data, and so the credential id,
 * is whatever the client sends. A victim's ids are handed to anyone who starts
 * an authentication ceremony for that victim (`allowCredentials`), so an
 * attacker could register their own key under the victim's id: the store
 * replaced the row, the victim's passkey became the attacker's, and the real
 * device was refused at the next sign-in.
 */
describe("warden > a WebAuthn credential id cannot be registered twice", () => {
	const VICTIM = { id: "victim", name: "victim@c9up.com" };
	const ATTACKER = { id: "attacker", name: "attacker@c9up.com" };

	it("refuses an attacker's key carrying the victim's credential id", async () => {
		const credentials = new MemoryWebauthnCredentialStore();
		const p = provider({ credentialStore: credentials });
		const victim = new FakeAuthenticator();
		const v = await p.startRegistration(VICTIM);
		expect(
			(
				await p.finishRegistration(
					v.state,
					VICTIM.id,
					victim.register(v.options.challenge),
				)
			).verified,
		).toBe(true);

		// The id the attacker learns from the victim's authentication options.
		const leaked = (await p.startAuthentication(VICTIM.id)).options
			.allowCredentials?.[0]?.id;
		expect(leaked).toBe(b64url(victim.credentialId));

		const forged = new FakeAuthenticator(victim.credentialId);
		const a = await p.startRegistration(ATTACKER);
		const res = await p.finishRegistration(
			a.state,
			ATTACKER.id,
			forged.register(a.options.challenge),
		);

		expect(res.verified).toBe(false);
		const stored = await credentials.findById(b64url(victim.credentialId));
		expect(stored?.userId).toBe(VICTIM.id);
		expect(await credentials.findByUser(VICTIM.id)).toHaveLength(1);
		expect(await credentials.findByUser(ATTACKER.id)).toHaveLength(0);

		// And the victim's real device still signs in.
		const auth = await p.startAuthentication(VICTIM.id);
		const ok = await p.finishAuthentication(
			auth.state,
			victim.authenticate(auth.options.challenge, 1),
		);
		expect(ok.verified).toBe(true);
	});

	it("refuses re-registering the same id for the same user", async () => {
		// Re-registration would reset the signature counter to the attestation's
		// value, erasing the cloned-authenticator evidence.
		const p = provider();
		const auth = new FakeAuthenticator();
		const first = await p.startRegistration(USER);
		await p.finishRegistration(
			first.state,
			USER.id,
			auth.register(first.options.challenge),
		);
		const again = await p.startRegistration(USER);
		const res = await p.finishRegistration(
			again.state,
			USER.id,
			auth.register(again.options.challenge),
		);

		expect(res.verified).toBe(false);
	});

	it("lets only one of two concurrent registrations of an id win", async () => {
		const credentials = new MemoryWebauthnCredentialStore();
		const p = provider({ credentialStore: credentials });
		const shared = randomBytes(16);
		const one = new FakeAuthenticator(shared);
		const two = new FakeAuthenticator(shared);
		const s1 = await p.startRegistration(VICTIM);
		const s2 = await p.startRegistration(ATTACKER);

		const results = await Promise.all([
			p.finishRegistration(
				s1.state,
				VICTIM.id,
				one.register(s1.options.challenge),
			),
			p.finishRegistration(
				s2.state,
				ATTACKER.id,
				two.register(s2.options.challenge),
			),
		]);

		expect(results.filter((r) => r.verified)).toHaveLength(1);
	});

	it("the in-memory store inserts, it never replaces", async () => {
		const credentials = new MemoryWebauthnCredentialStore();
		const row = {
			id: "cred",
			userId: VICTIM.id,
			publicKey: "pk",
			alg: -7,
			counter: 0,
		};
		await credentials.save(row);

		await expect(
			credentials.save({ ...row, userId: ATTACKER.id }),
		).rejects.toMatchObject({ code: "E_WARDEN_WEBAUTHN_CREDENTIAL_EXISTS" });
		expect((await credentials.findById("cred"))?.userId).toBe(VICTIM.id);
	});
});

/**
 * Attacker-supplied bytes are input, not an internal error.
 *
 * A truncated attestation reached the caller as
 * `CBOR: item starts past the end of the buffer` — a 500 for a bad request,
 * which tells whoever sent it that they reached something not expecting them.
 * The method promises `{ verified: false }` for an invalid response.
 */
describe("warden > malformed WebAuthn input", () => {
	it("refuses a truncated attestation instead of throwing", async () => {
		// Genuine everything EXCEPT the attestation, so the client data passes
		// and the decoder is actually reached — which is where it threw.
		const p = provider();
		const auth = new FakeAuthenticator();
		const { options, state } = await p.startRegistration(USER);
		const genuine = auth.register(options.challenge);

		const res = await p.finishRegistration(state, USER.id, {
			...genuine,
			response: { ...genuine.response, attestationObject: "" },
		} as never);

		expect(res.verified).toBe(false);
	});
});

describe("warden > the challenge TTL has to be a duration", () => {
	it.each([0, -1, Number.NaN, Number.POSITIVE_INFINITY])(
		"refuses %p",
		(value) => {
			// Infinity and NaN mean the challenge never expires, against a
			// contract that says it MUST be time-bound.
			expect(() => new MemoryWebauthnChallengeStore(value)).toThrow(
				/positive integer/,
			);
		},
	);

	it("treats a deadline of exactly now as expired", async () => {
		vi.useFakeTimers();
		try {
			const store = new MemoryWebauthnChallengeStore(1000);
			await store.save("s", {
				kind: "authentication",
				challenge: "c",
				userId: "u",
			});

			vi.advanceTimersByTime(1000);

			// `<` left it valid for the remainder of that millisecond.
			expect(await store.take("s")).toBeNull();
		} finally {
			vi.useRealTimers();
		}
	});
});

describe("warden > WebauthnProvider — offered algorithms", () => {
	it("refuses a key whose algorithm the server did not offer", async () => {
		const credentials = new MemoryWebauthnCredentialStore();
		// RS256 only; the fake authenticator answers with an ES256 key.
		const p = new WebauthnProvider({
			rpName: "Fluveo",
			rpID: RP_ID,
			origin: ORIGIN,
			supportedAlgorithms: [-257],
			credentialStore: credentials,
		});
		const auth = new FakeAuthenticator();
		const { options, state } = await p.startRegistration(USER);
		const res = await p.finishRegistration(
			state,
			USER.id,
			auth.register(options.challenge),
		);
		expect(res.verified).toBe(false);
		expect(await credentials.findByUser(USER.id)).toEqual([]);
	});
});

describe("WebauthnProvider > a clientDataJSON that is not a JSON object", () => {
	// Anonymous input: a 4-byte `null` used to dereference null and escape as a
	// TypeError (a 500), after the ceremony had already been consumed.
	const payloads = ["null", "[]", '"x"', "1", "true"];

	function provider(): WebauthnProvider {
		return new WebauthnProvider({
			rpName: "Fluveo",
			rpID: RP_ID,
			origin: ORIGIN,
		});
	}

	it.each(payloads)(
		"finishAuthentication answers unverified for %s",
		async (json) => {
			const wa = provider();
			const { state } = await wa.startAuthentication("u1");
			const result = await wa.finishAuthentication(state, {
				id: "a",
				rawId: "a",
				type: "public-key",
				response: {
					clientDataJSON: Buffer.from(json).toString("base64url"),
					authenticatorData: "",
					signature: "",
				},
			});
			expect(result).toEqual({ verified: false });
		},
	);

	it.each(payloads)(
		"finishRegistration answers unverified for %s",
		async (json) => {
			const wa = provider();
			const { state } = await wa.startRegistration({ id: "u1", name: "u1" });
			const result = await wa.finishRegistration(state, "u1", {
				id: "a",
				rawId: "a",
				type: "public-key",
				response: {
					clientDataJSON: Buffer.from(json).toString("base64url"),
					attestationObject: "",
				},
			});
			expect(result).toEqual({ verified: false });
		},
	);
});
