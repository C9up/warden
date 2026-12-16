/**
 * @module @c9up/warden
 * @description Warden — Authentication & authorization for the Ream framework
 * @implements FR48, FR49, FR50, FR51, FR52, FR53
 */

import "./augmentations.js";

export type {
	AccessTokenAttributes,
	AccessTokenStore,
	AccessTokensProviderContract,
	AccessTokensProviderOptions,
	CreateAccessTokenOptions,
	StoredAccessToken,
	TokenOwner,
} from "./AccessToken.js";
export {
	AccessToken,
	AccessTokensProvider,
	crc32,
	MemoryAccessTokenStore,
} from "./AccessToken.js";

export type {
	AttemptCount,
	AttemptRedisClient,
	AttemptRedisSource,
	AttemptStore,
} from "./AttemptStore.js";
export { MemoryAttemptStore, RedisAttemptStore } from "./AttemptStore.js";
export type { AuthAttempt, ExtractedCredentials } from "./Authenticator.js";
export {
	API_KEY_GUARD_NAMES,
	Authenticator,
	extractCredentials,
	GuardAccessor,
} from "./Authenticator.js";
export type {
	AuthConfig,
	AuthResult,
	AuthStrategy,
	CurrentAccessToken,
	UserPayload,
} from "./AuthManager.js";
export {
	AuthManager,
	authEventPrefix,
	tokenAllows,
	type WardenEmitter,
} from "./AuthManager.js";
export type {
	AttemptDecision,
	AuthRateLimiterConfig,
} from "./AuthRateLimiter.js";
export { AuthRateLimiter } from "./AuthRateLimiter.js";
export type {
	AuthFinder,
	AuthFinderHasher,
	AuthFinderOptions,
} from "./authFinder.js";
export { authFinder } from "./authFinder.js";
export { AbilitiesBuilder } from "./bouncer/AbilitiesBuilder.js";
export { AuthorizationResponse } from "./bouncer/AuthorizationResponse.js";
export { BasePolicy } from "./bouncer/BasePolicy.js";
export { Bouncer } from "./bouncer/Bouncer.js";
export {
	action,
	allowGuest,
	getActionMetadata,
} from "./bouncer/decorators.js";
export type { PolicyAuthorizer } from "./bouncer/PolicyAuthorizer.js";
export type {
	Ability,
	AbilityOptions,
	AuthorizerResponse,
	BouncerContext,
	BouncerEmitter,
	PolicyContainerResolver,
} from "./bouncer/types.js";
export type {
	GuardFactory,
	WardenConfig,
} from "./config.js";
export {
	apiKeyGuard,
	basicAuthGuard,
	defineConfig,
	jwtGuard,
	sessionGuard,
} from "./config.js";
export { configure } from "./configure.js";
export type { TokenDuration } from "./duration.js";
export { parseDurationSeconds } from "./duration.js";
export * as errors from "./errors.js";
export {
	Guard,
	getGuardMetadata,
	getPermissionMetadata,
	getRequireMfaMetadata,
	getRoleMetadata,
	Permission,
	RequireMfa,
	Role,
} from "./Guard.js";
export type {
	BackupCodesConfig,
	BackupCodesResult,
	BackupCodeVerification,
} from "./mfa/BackupCodesProvider.js";
export { BackupCodesProvider } from "./mfa/BackupCodesProvider.js";
export type {
	MfaChangeOptions,
	MfaEnrollOptions,
	MfaFactor,
	MfaFactorKind,
	MfaFactorStore,
	MfaFactorSummary,
	MfaManagerConfig,
	MfaRateLimitConfig,
} from "./mfa/MfaManager.js";
export { MemoryMfaFactorStore, MfaManager } from "./mfa/MfaManager.js";
export type {
	OtpChallenge,
	OtpChallengeStore,
	OtpConfig,
	OtpDeliveryChannel,
	OtpFailureReason,
	OtpStartResult,
	OtpVerification,
} from "./mfa/OtpProvider.js";
export { MemoryOtpChallengeStore, OtpProvider } from "./mfa/OtpProvider.js";
export type {
	ReplayRedisClient,
	TotpAlgorithm,
	TotpConfig,
	TotpEnrollment,
	TotpReplayGuard,
} from "./mfa/TotpProvider.js";
export {
	MemoryTotpReplayGuard,
	RedisTotpReplayGuard,
	TotpProvider,
} from "./mfa/TotpProvider.js";
export type {
	AuthenticationOptionsJSON,
	AuthenticationResponseJSON,
	RegistrationOptionsJSON,
	RegistrationResponseJSON,
	StoredPasskey,
	WebauthnAuthenticationResult,
	WebauthnCeremony,
	WebauthnChallengeStore,
	WebauthnConfig,
	WebauthnCredentialStore,
	WebauthnRegistrationResult,
	WebauthnUser,
	WebauthnVerification,
} from "./mfa/WebauthnProvider.js";
export {
	MemoryWebauthnChallengeStore,
	MemoryWebauthnCredentialStore,
	WebauthnProvider,
} from "./mfa/WebauthnProvider.js";
export { quasarConnection } from "./quasar.js";
export type {
	RedisBlacklistConfig,
	RedisLikeClient,
} from "./RedisBlacklistDriver.js";
export { RedisBlacklistDriver } from "./RedisBlacklistDriver.js";
export type {
	MintedRefreshToken,
	RefreshTokenDriver,
	RefreshTokenRotation,
	RefreshTokenSuccessor,
	StoredRefreshToken,
} from "./RefreshTokenStore.js";
export {
	decodeRefreshToken,
	MemoryRefreshTokenDriver,
	mintRefreshToken,
	rotateRefreshToken,
} from "./RefreshTokenStore.js";
export {
	DEFAULT_SECRET_LENGTH,
	decodeTokenValue,
	encodeTokenValue,
	hashSecret,
	MemoryRememberMeTokenDriver,
	type MintedRememberMeToken,
	mintRememberMeToken,
	RememberMeToken,
	type RememberMeTokenDriver,
	type StoredRememberMeToken,
	safeCompareHashes,
	verifyAndRecycleRememberMeToken,
} from "./RememberMeToken.js";
export type {
	BlacklistDegradeEvent,
	ResilientBlacklistConfig,
} from "./ResilientBlacklistDriver.js";
export { ResilientBlacklistDriver } from "./ResilientBlacklistDriver.js";
export { MemoryRightsStore } from "./rights/MemoryRightsStore.js";
export { RightsResolver } from "./rights/RightsResolver.js";
export type {
	EffectivePermissions,
	RightsStore,
	Scope,
} from "./rights/types.js";
export { scopeKey } from "./rights/types.js";
export { Secret } from "./Secret.js";
export type { ApiKeyConfig } from "./strategies/ApiKeyStrategy.js";
export { ApiKeyStrategy } from "./strategies/ApiKeyStrategy.js";
export type { BasicAuthConfig } from "./strategies/BasicAuthStrategy.js";
export {
	BasicAuthStrategy,
	basicAuthChallenge,
	decodeBasicAuth,
	safeCompare,
} from "./strategies/BasicAuthStrategy.js";
export type {
	JwtClaims,
	JwtStrategyConfig,
	SignTokenOptions,
} from "./strategies/JwtStrategy.js";
export { generateJwtSecret, JwtStrategy } from "./strategies/JwtStrategy.js";
export type {
	RememberMeCookieAttributes,
	SessionGuardState,
	SessionStore,
	SessionStrategyConfig,
} from "./strategies/SessionStrategy.js";
export {
	createSessionGuardState,
	SessionStrategy,
} from "./strategies/SessionStrategy.js";
export type { BlacklistDriver } from "./TokenBlacklist.js";
export { MemoryBlacklistDriver, TokenBlacklist } from "./TokenBlacklist.js";
