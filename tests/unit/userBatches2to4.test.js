import { beforeEach, describe, expect, it, vi } from "vitest";

const mockEnv = {
    APP_NAME: "auth_saas",
    API_PREFIX: "/api/v1",
    FRONTEND_URL: "https://frontend.local",
    REFRESH_COOKIE_NAME: "refresh_token",
    REFRESH_TTL_SECONDS: 604800,
    OTP_TTL_SECONDS: 300,
    CHALLENGE_TTL_SECONDS: 300,
    EMAIL_CHANGE_TTL_SECONDS: 600,
    MAX_OTP_ATTEMPTS: 5,
    MAX_FAILED_LOGINS: 5,
    DELETION_GRACE_DAYS: 30,
    BCRYPT_ROUNDS: 4,
};

const mockClient = {
    query: vi.fn(),
    release: vi.fn(),
};

const mockPool = {
    query: vi.fn(),
    connect: vi.fn(async () => mockClient),
};

const redisMap = new Map();
const mockRedis = {
    get: vi.fn(async (k) => redisMap.get(k) ?? null),
    set: vi.fn(async (k, v) => {
        redisMap.set(k, v);
    }),
    del: vi.fn(async (...ks) => {
        for (const k of ks) redisMap.delete(k);
    }),
    ttl: vi.fn(async () => 0),
    incr: vi.fn(async () => 1),
    expire: vi.fn(async () => 1),
};

const mockMailSend = vi.fn(async () => true);

vi.mock("#config", () => ({
    env: mockEnv,
    pool: mockPool,
    redis: mockRedis,
}));
vi.mock("../../src/services/email.services.js", () => ({
    MailService: { sendEmail: mockMailSend },
}));
vi.mock("#utils", async () => {
    const crypto = await import("node:crypto");
    return {
        generateOTP: vi.fn(() => "123456"),
        generateRefreshToken: vi.fn(() => ({
            rawToken: "raw-refresh-tok",
            tokenHash: crypto
                .createHash("sha256")
                .update("raw-refresh-tok")
                .digest("hex"),
        })),
        hashToken: (t) =>
            crypto.createHash("sha256").update(String(t)).digest("hex"),
        signAccessToken: vi.fn(async ({ userId, envId }) => `jwt:${userId}:${envId}`),
        verifyAccessToken: vi.fn(async (token) => {
            const [, sub, env_id, app_id, sid] = token.split(":");
            return { sub, env_id, app_id, sid };
        }),
        logger: { debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() },
    };
});

const authServices = await import("../../src/services/auth.services.js");
const { userMeServices } = await import("../../src/services/userMe.services.js");
const { userSessionsServices } = await import(
    "../../src/services/userSessions.services.js"
);
const { requireUserAuth } = await import(
    "../../src/middlewares/userAuth.middlewares.js"
);
const { formatLastActive } = await import(
    "../../src/services/userAudit.helpers.js"
);
const { updateUserProfileSchema } = await import(
    "../../src/validators/userMe.validators.js"
);
const { ForbiddenError, UnauthorizedError } = await import("#errors");

const TENANT = {
    env_id: "11111111-1111-4111-8111-111111111111",
    application_id: "22222222-2222-4222-8222-222222222222",
    env_type: "development",
    allowed_origins: ["https://frontend.local"],
    redirect_uris: ["https://frontend.local/auth/callback"],
    auth_config: {
        methods: {
            password: true,
            email_otp: true,
            magic_link: true,
            passkeys: true,
        },
        username: { enabled: true, required: false, cooldown_days: 30 },
        mfa: { policy: "optional", allowed_methods: ["totp", "email_otp"] },
        session: { access_token_ttl_sec: 900, refresh_token_ttl_sec: 604800 },
    },
};

const USER_ID = "33333333-3333-4333-8333-333333333333";
const SESS_ID = "44444444-4444-4444-8444-444444444444";

describe("Batch 2 — Core End-User Auth", () => {
    beforeEach(() => {
        vi.clearAllMocks();
        redisMap.clear();
        mockPool.connect.mockResolvedValue(mockClient);
    });

    it("stores Redis-pending signup and rejects disallowed magic-link redirectUrl", async () => {
        mockPool.query
            .mockResolvedValueOnce({ rowCount: 0 }) // purgeExpiredDeletedUsers
            .mockResolvedValueOnce({ rows: [] }) // existingEmail
            .mockResolvedValueOnce({ rows: [] }) // existingUsername
            .mockResolvedValueOnce({ rows: [] }) // reservedUsername
            .mockResolvedValueOnce({ rows: [] }); // audit_logs

        const res = await authServices.signupUser({
            tenant: TENANT,
            payload: {
                email: "alice@example.com",
                password: "Password123!",
                username: "alice_dev",
            },
            ip: "127.0.0.1",
            userAgent: "Chrome",
        });

        expect(res.email).toBe("alice@example.com");
        expect(mockMailSend).toHaveBeenCalledTimes(1);
        expect(
            redisMap.has(`user:signup:pending:${TENANT.env_id}:alice@example.com`),
        ).toBe(true);

        await expect(
            authServices.requestMagicLink({
                tenant: TENANT,
                email: "alice@example.com",
                redirectUrl: "https://evil.example.com/steal",
                ip: "127.0.0.1",
                userAgent: "Chrome",
            }),
        ).rejects.toThrow(ForbiddenError);
    });

    it("enforces cross-tenant JWT isolation in requireUserAuth", async () => {
        const req = {
            tenant: TENANT,
            headers: {
                authorization: `Bearer jwt:${USER_ID}:99999999-9999-4999-8999-999999999999:${TENANT.application_id}:${SESS_ID}`,
            },
            originalUrl: "/api/v1/me",
            method: "GET",
        };
        const next = vi.fn();

        await requireUserAuth(req, {}, next);

        expect(next).toHaveBeenCalledWith(expect.any(UnauthorizedError));
    });
});

describe("Batch 3 — Profile, Visibility, Username Cooldown & Validators", () => {
    beforeEach(() => {
        vi.clearAllMocks();
    });

    it("validates profile constraints (max 10 socialLinks, max 200 activityStatus, hex accentColor)", () => {
        expect(
            updateUserProfileSchema.validate({
                displayName: "Alice",
                activityStatus: "Shipping Batch 4 🚀",
                accentColor: "#4f46e5",
                profileVisibility: "private",
            }).error,
        ).toBeUndefined();

        expect(
            updateUserProfileSchema.validate({
                activityStatus: "x".repeat(201),
            }).error,
        ).toBeDefined();

        expect(
            updateUserProfileSchema.validate({
                socialLinks: Array.from({ length: 11 }, (_, i) => ({
                    platform: `p${i}`,
                    url: `https://example.com/${i}`,
                })),
            }).error,
        ).toBeDefined();
    });

    it("returns redirect notice when looking up an old username within the 30-day hold window", async () => {
        const reservedUntil = new Date(Date.now() + 10 * 86400_000);
        mockPool.query
            .mockResolvedValueOnce({ rowCount: 0 }) // purge
            .mockResolvedValueOnce({ rows: [] }) // active user lookup
            .mockResolvedValueOnce({
                rows: [
                    {
                        old_username: "old_alice",
                        new_username: "new_alice",
                        current_username: "new_alice",
                        reserved_until: reservedUntil,
                    },
                ],
            });

        const res = await userMeServices.getPublicProfileByUsername({
            tenant: TENANT,
            username: "old_alice",
        });

        expect(res.redirect).toBe(true);
        expect(res.newUsername).toBe("new_alice");
    });

    it("formats lastActive as relative minutes/hours and DD/MM/YYYY after 24h", () => {
        expect(formatLastActive(new Date(Date.now() - 5 * 60_000))).toBe(
            "5 minutes ago",
        );
        expect(formatLastActive(new Date(Date.now() - 3 * 3600_000))).toBe(
            "3 hours ago",
        );
        expect(formatLastActive("2026-03-09T10:00:00.000Z")).toBe(
            "Last active on 09/03/2026",
        );
    });
});

describe("Batch 4 — Centralized Sessions & Notifications", () => {
    beforeEach(() => {
        vi.clearAllMocks();
    });

    it("lists active sessions and flags isCurrent accurately", async () => {
        const otherSessionId = "55555555-5555-4555-8555-555555555555";
        mockPool.query.mockResolvedValueOnce({
            rows: [
                {
                    id: SESS_ID,
                    family_id: "fam-1",
                    device_name: "Chrome on Linux",
                    browser: "Chrome",
                    os: "Linux",
                    ip_address: "127.0.0.1",
                    last_active_at: new Date(),
                    expires_at: new Date(Date.now() + 86400_000),
                    created_at: new Date(),
                },
                {
                    id: otherSessionId,
                    family_id: "fam-2",
                    device_name: "Safari on iOS",
                    browser: "Safari",
                    os: "iOS",
                    ip_address: "10.0.0.2",
                    last_active_at: new Date(),
                    expires_at: new Date(Date.now() + 86400_000),
                    created_at: new Date(),
                },
            ],
        });

        const res = await userSessionsServices.listActiveSessions({
            tenant: TENANT,
            userId: USER_ID,
            currentSessionId: SESS_ID,
        });

        expect(res.count).toBe(2);
        expect(res.sessions[0].isCurrent).toBe(true);
        expect(res.sessions[1].isCurrent).toBe(false);
    });
});
