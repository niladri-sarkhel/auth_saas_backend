import { beforeEach, describe, expect, it, vi } from "vitest";

const mockEnv = {
    OTP_TTL_SECONDS: 300,
    MAX_OTP_ATTEMPTS: 5,
    DELETION_GRACE_DAYS: 30,
};

const mockClient = {
    query: vi.fn(),
    release: vi.fn(),
};

const mockPool = {
    query: vi.fn(),
    connect: vi.fn(async () => mockClient),
};

const mockRedis = {
    get: vi.fn(),
    set: vi.fn(),
    del: vi.fn(),
    ttl: vi.fn(),
};

const mockMailService = {
    sendEmail: vi.fn(),
};

vi.mock("#config", () => ({
    env: mockEnv,
    pool: mockPool,
    redis: mockRedis,
}));
vi.mock("#services", () => ({
    MailService: mockMailService,
}));
vi.mock("#utils", () => ({
    generateOTP: vi.fn(() => "654321"),
    logger: { debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() },
}));

const { devAppsServices } = await import(
    "../../src/services/dev_services/apps.services.js"
);
const {
    createAppSchema,
    updateAppSchema,
    updateEnvironmentSchema,
} = await import("../../src/validators/dev_validators/apps.validators.js");
const { BadRequestError, ConflictError, ForbiddenError } = await import("#errors");

const DEV_ID = "11111111-1111-4111-8111-111111111111";
const APP_ID = "22222222-2222-4222-8222-222222222222";
const ENV_UUID = "33333333-3333-4333-8333-333333333333";

describe("DevApps validators", () => {
    it("normalizes valid origins and rejects origins with paths", () => {
        const ok = updateEnvironmentSchema.validate({
            allowedOrigins: ["https://app.example.com/", "http://localhost:5173"],
            redirectUris: ["https://app.example.com/auth/callback"],
            authConfig: {
                methods: { magic_link: false },
                session: { access_token_ttl_sec: 900 },
            },
        });
        expect(ok.error).toBeUndefined();
        expect(ok.value.allowedOrigins).toEqual([
            "https://app.example.com",
            "http://localhost:5173",
        ]);

        const bad = updateEnvironmentSchema.validate({
            allowedOrigins: ["https://app.example.com/subpath"],
        });
        expect(bad.error).toBeDefined();
    });

    it("validates create/update app slug rules", () => {
        expect(
            createAppSchema.validate({ name: "My App", slug: "my-app-1" }).error,
        ).toBeUndefined();
        expect(
            updateAppSchema.validate({ slug: "Invalid_Slug!" }).error,
        ).toBeDefined();
    });
});

describe("DevAppsServices — environments, grace period, and cache invalidation", () => {
    beforeEach(() => {
        vi.clearAllMocks();
        mockPool.connect.mockResolvedValue(mockClient);
    });

    it("parses environment identifier as either UUID or 'development' / 'production'", () => {
        expect(devAppsServices._parseEnvIdentifier("development")).toEqual({
            by: "env_type",
            value: "development",
        });
        expect(devAppsServices._parseEnvIdentifier("PRODUCTION")).toEqual({
            by: "env_type",
            value: "production",
        });
        expect(devAppsServices._parseEnvIdentifier(ENV_UUID)).toEqual({
            by: "id",
            value: ENV_UUID,
        });
        expect(() => devAppsServices._parseEnvIdentifier("staging")).toThrow(
            BadRequestError,
        );
    });

    it("deep-merges partial authConfig without losing existing nested fields", () => {
        const existing = {
            methods: {
                password: true,
                email_otp: true,
                magic_link: true,
                passkeys: true,
                oauth: { google: false, github: true, facebook: false },
            },
            username: { enabled: true, required: false, cooldown_days: 30 },
            mfa: { policy: "optional", allowed_methods: ["totp", "email_otp"] },
            session: { access_token_ttl_sec: 900, refresh_token_ttl_sec: 604800 },
        };

        const merged = devAppsServices._deepMergeAuthConfig(existing, {
            methods: { magic_link: false, oauth: { google: true } },
            session: { access_token_ttl_sec: 600 },
        });

        expect(merged.methods.password).toBe(true);
        expect(merged.methods.magic_link).toBe(false);
        expect(merged.methods.oauth).toEqual({
            google: true,
            github: true,
            facebook: false,
        });
        expect(merged.username).toEqual(existing.username);
        expect(merged.session).toEqual({
            access_token_ttl_sec: 600,
            refresh_token_ttl_sec: 604800,
        });
    });

    it("blocks reusing a slug that is reserved by a pending-deletion app within the 30-day grace window", async () => {
        const futureDate = new Date(Date.now() + 10 * 24 * 60 * 60 * 1000);
        mockClient.query
            .mockResolvedValueOnce({}) // BEGIN
            .mockResolvedValueOnce({ rows: [] }) // purge SELECT expired envs
            .mockResolvedValueOnce({ rowCount: 0 }) // purge DELETE expired apps
            .mockResolvedValueOnce({
                rows: [
                    {
                        id: APP_ID,
                        deleted_at: new Date(),
                        deletion_scheduled_for: futureDate,
                    },
                ],
            }) // dupCheck
            .mockResolvedValueOnce({}); // ROLLBACK

        await expect(
            devAppsServices.createApp({
                developerId: DEV_ID,
                name: "Acme",
                slug: "acme",
            }),
        ).rejects.toThrow(ConflictError);
    });

    it("rotates environment secret key (prefix <= 16 chars) and invalidates tenant Redis cache", async () => {
        const envRow = {
            id: ENV_UUID,
            application_id: APP_ID,
            env_type: "production",
            publishable_key: "pk_live_1234567890abcdef1234567890abcdef",
            secret_key_prefix: "sk_live_oldprefx",
            allowed_origins: ["https://acme.com"],
            redirect_uris: [],
            auth_config: {},
            oauth_credentials: {},
            created_at: new Date(),
            updated_at: new Date(),
        };

        mockPool.query
            .mockResolvedValueOnce({ rows: [] }) // purge SELECT
            .mockResolvedValueOnce({ rowCount: 0 }) // purge DELETE
            .mockResolvedValueOnce({
                rows: [
                    {
                        id: APP_ID,
                        developer_id: DEV_ID,
                        name: "Acme",
                        slug: "acme",
                        deleted_at: null,
                        deletion_scheduled_for: null,
                    },
                ],
            }) // _loadOwnedApp
            .mockResolvedValueOnce({ rows: [envRow] }) // _loadOwnedEnvironment
            .mockImplementationOnce(async (_sql, params) => ({
                rows: [{ ...envRow, secret_key_prefix: params[2] }],
            })); // UPDATE secret

        const result = await devAppsServices.rotateEnvironmentSecret({
            developerId: DEV_ID,
            appId: APP_ID,
            envId: "production",
        });

        expect(result.environment.secretKey).toMatch(/^sk_live_[0-9a-f]{48}$/);
        expect(result.environment.secretKeyPrefix).toHaveLength(16);
        expect(result.environment.secretKey.startsWith(result.environment.secretKeyPrefix)).toBe(
            true,
        );
        expect(mockRedis.del).toHaveBeenCalledWith(
            "tenant:pk:pk_live_1234567890abcdef1234567890abcdef",
        );
    });

    it("permanently purges an expired app on restore and throws ForbiddenError", async () => {
        const pastDate = new Date(Date.now() - 1000);
        mockClient.query
            .mockResolvedValueOnce({}) // BEGIN
            .mockResolvedValueOnce({
                rows: [
                    {
                        id: APP_ID,
                        developer_id: DEV_ID,
                        name: "Expired App",
                        slug: "expired-app",
                        deleted_at: new Date(Date.now() - 31 * 24 * 60 * 60 * 1000),
                        deletion_scheduled_for: pastDate,
                    },
                ],
            }) // SELECT app
            .mockResolvedValueOnce({
                rows: [{ publishable_key: "pk_test_expired" }],
            }) // SELECT env publishable_keys
            .mockResolvedValueOnce({ rowCount: 1 }) // DELETE expired app
            .mockResolvedValueOnce({}); // COMMIT

        await expect(
            devAppsServices.restoreApp({ developerId: DEV_ID, appId: APP_ID }),
        ).rejects.toThrow(ForbiddenError);

        expect(mockRedis.del).toHaveBeenCalledWith("tenant:pk:pk_test_expired");
    });
});
