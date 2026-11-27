import { beforeEach, describe, expect, it, vi } from "vitest";

const mockEnv = {
    API_PREFIX: "/api/v1",
    DEV_REFRESH_COOKIE_NAME: "dev_refresh_token",
    REFRESH_TTL_SECONDS: 604800,
};

const mockDevAuthServices = {
    verifySignupOtp: vi.fn(),
    verifySigninOtp: vi.fn(),
    refresh: vi.fn(),
    signout: vi.fn(),
    resetPassword: vi.fn(),
};

const mockDevMeServices = {
    addNewEmailForChange: vi.fn(),
    verifyNewEmailForChange: vi.fn(),
    verifyAndUpdatePassword: vi.fn(),
    verifyAccountDeletion: vi.fn(),
};

const mockLogger = {
    debug: vi.fn(),
    info: vi.fn(),
    warn: vi.fn(),
    error: vi.fn(),
};

vi.mock("#config", () => ({ env: mockEnv }));
vi.mock("#services", () => ({
    devAuthServices: mockDevAuthServices,
    devMeServices: mockDevMeServices,
}));
vi.mock("#utils", () => ({ logger: mockLogger }));

const { devAuthControllers } = await import(
    "../../src/controllers/dev_controllers/auth.controllers.js"
);
const { devMeControllers } = await import(
    "../../src/controllers/dev_controllers/me.controllers.js"
);
const { BadRequestError, UnauthorizedError } = await import("#errors");

function createMockRes() {
    const res = {
        statusCode: 200,
        body: null,
        cookie: vi.fn(),
        clearCookie: vi.fn(),
        status(code) {
            this.statusCode = code;
            return this;
        },
        json(payload) {
            this.body = payload;
            return this;
        },
    };
    return res;
}

const expectedCookieBaseOptions = {
    httpOnly: true,
    secure: true,
    sameSite: "lax",
    path: "/api/v1/dev/auth",
};

describe("DevAuthControllers — HttpOnly Cookie Only transport", () => {
    beforeEach(() => {
        vi.clearAllMocks();
    });

    it("sets HttpOnly cookie and omits refreshToken from JSON on verifySignupOtp", async () => {
        const expiresAt = new Date(Date.now() + 60_000).toISOString();
        mockDevAuthServices.verifySignupOtp.mockResolvedValue({
            developer: { id: "dev-1", email: "dev@example.com" },
            accessToken: "access-jwt",
            refreshToken: "raw-refresh-secret",
            sessionId: "sess-1",
            expiresAt,
        });

        const req = {
            body: { email: "dev@example.com", otp: "123456" },
            headers: {},
        };
        const res = createMockRes();
        const next = vi.fn();

        await devAuthControllers.verifySignupOtp(req, res, next);

        expect(next).not.toHaveBeenCalled();
        expect(res.statusCode).toBe(201);
        expect(res.cookie).toHaveBeenCalledWith(
            "dev_refresh_token",
            "raw-refresh-secret",
            expect.objectContaining(expectedCookieBaseOptions),
        );
        expect(res.body.data).not.toHaveProperty("refreshToken");
        expect(res.body.data.accessToken).toBe("access-jwt");
    });

    it("sets HttpOnly cookie and omits refreshToken from JSON on verifySigninOtp", async () => {
        const expiresAt = new Date(Date.now() + 60_000).toISOString();
        mockDevAuthServices.verifySigninOtp.mockResolvedValue({
            developer: { id: "dev-1", email: "dev@example.com" },
            accessToken: "access-jwt",
            refreshToken: "raw-refresh-secret",
            sessionId: "sess-1",
            expiresAt,
        });

        const req = {
            body: { challengeId: "chal-1", otp: "123456" },
            headers: {},
        };
        const res = createMockRes();
        const next = vi.fn();

        await devAuthControllers.verifySigninOtp(req, res, next);

        expect(next).not.toHaveBeenCalled();
        expect(res.statusCode).toBe(200);
        expect(res.cookie).toHaveBeenCalledWith(
            "dev_refresh_token",
            "raw-refresh-secret",
            expect.objectContaining(expectedCookieBaseOptions),
        );
        expect(res.body.data).not.toHaveProperty("refreshToken");
    });

    it("reads refresh token ONLY from HttpOnly cookie (ignores body.refreshToken)", async () => {
        const expiresAt = new Date(Date.now() + 60_000).toISOString();
        mockDevAuthServices.refresh.mockResolvedValue({
            accessToken: "rotated-access",
            refreshToken: "rotated-refresh",
            sessionId: "sess-2",
            expiresAt,
        });

        const req = {
            cookies: { dev_refresh_token: "cookie-refresh-token" },
            body: { refreshToken: "ignored-body-token" },
            headers: {},
        };
        const res = createMockRes();
        const next = vi.fn();

        await devAuthControllers.refresh(req, res, next);

        expect(mockDevAuthServices.refresh).toHaveBeenCalledWith(
            expect.objectContaining({ refreshToken: "cookie-refresh-token" }),
        );
        expect(res.cookie).toHaveBeenCalledWith(
            "dev_refresh_token",
            "rotated-refresh",
            expect.objectContaining(expectedCookieBaseOptions),
        );
        expect(res.body.data).not.toHaveProperty("refreshToken");
    });

    it("passes null when cookie is missing even if body.refreshToken is provided, and clears cookie on 401", async () => {
        mockDevAuthServices.refresh.mockRejectedValue(
            new UnauthorizedError({ message: "Refresh token is required" }),
        );

        const req = {
            cookies: {},
            body: { refreshToken: "body-only-token" },
            headers: {},
        };
        const res = createMockRes();
        const next = vi.fn();

        await devAuthControllers.refresh(req, res, next);

        expect(mockDevAuthServices.refresh).toHaveBeenCalledWith(
            expect.objectContaining({ refreshToken: null }),
        );
        expect(res.clearCookie).toHaveBeenCalledWith(
            "dev_refresh_token",
            expectedCookieBaseOptions,
        );
        expect(next).toHaveBeenCalledWith(expect.any(UnauthorizedError));
    });

    it("signout reads refresh token ONLY from cookie and clears cookie", async () => {
        mockDevAuthServices.signout.mockResolvedValue({ message: "Signed out successfully" });

        const req = {
            cookies: { dev_refresh_token: "cookie-token" },
            body: { refreshToken: "ignored-body-token" },
            headers: {},
        };
        const res = createMockRes();
        const next = vi.fn();

        await devAuthControllers.signout(req, res, next);

        expect(mockDevAuthServices.signout).toHaveBeenCalledWith({
            refreshToken: "cookie-token",
        });
        expect(res.clearCookie).toHaveBeenCalledWith(
            "dev_refresh_token",
            expectedCookieBaseOptions,
        );
    });
});

describe("DevMeControllers — x-email-change-token header only & cookie cleanup", () => {
    beforeEach(() => {
        vi.clearAllMocks();
    });

    it("reads emailChangeToken from x-email-change-token header on addNewEmailForChange", async () => {
        mockDevMeServices.addNewEmailForChange.mockResolvedValue({ email: "new@example.com" });

        const req = {
            dev: { id: "dev-1" },
            headers: { "x-email-change-token": "  header-session-token  " },
            body: { email: "new@example.com" },
        };
        const res = createMockRes();
        const next = vi.fn();

        await devMeControllers.addNewEmailForChange(req, res, next);

        expect(next).not.toHaveBeenCalled();
        expect(mockDevMeServices.addNewEmailForChange).toHaveBeenCalledWith({
            developerId: "dev-1",
            email: "new@example.com",
            emailChangeToken: "header-session-token",
        });
    });

    it("rejects addNewEmailForChange when token is sent only in JSON body", async () => {
        const req = {
            dev: { id: "dev-1" },
            headers: {},
            body: { email: "new@example.com", emailChangeToken: "body-token" },
        };
        const res = createMockRes();
        const next = vi.fn();

        await devMeControllers.addNewEmailForChange(req, res, next);

        expect(mockDevMeServices.addNewEmailForChange).not.toHaveBeenCalled();
        expect(next).toHaveBeenCalledWith(expect.any(BadRequestError));
        expect(next.mock.calls[0][0].message).toContain("x-email-change-token");
    });

    it("rejects verifyNewEmailForChange when x-email-change-token header is missing", async () => {
        const req = {
            dev: { id: "dev-1" },
            headers: {},
            body: { otp: "123456", emailChangeToken: "body-token" },
        };
        const res = createMockRes();
        const next = vi.fn();

        await devMeControllers.verifyNewEmailForChange(req, res, next);

        expect(mockDevMeServices.verifyNewEmailForChange).not.toHaveBeenCalled();
        expect(next).toHaveBeenCalledWith(expect.any(BadRequestError));
    });

    it("clears dev refresh cookie after verifyNewEmailForChange, verifyAndUpdatePassword, and verifyAccountDeletion", async () => {
        mockDevMeServices.verifyNewEmailForChange.mockResolvedValue({ message: "updated" });
        mockDevMeServices.verifyAndUpdatePassword.mockResolvedValue({ message: "updated" });
        mockDevMeServices.verifyAccountDeletion.mockResolvedValue({ message: "scheduled" });

        const res1 = createMockRes();
        await devMeControllers.verifyNewEmailForChange(
            {
                dev: { id: "dev-1" },
                headers: { "x-email-change-token": "hdr-tok" },
                body: { otp: "123456" },
            },
            res1,
            vi.fn(),
        );
        expect(res1.clearCookie).toHaveBeenCalledWith(
            "dev_refresh_token",
            expectedCookieBaseOptions,
        );

        const res2 = createMockRes();
        await devMeControllers.verifyAndUpdatePassword(
            {
                dev: { id: "dev-1" },
                headers: {},
                body: { otp: "123456", newPassword: "new-password" },
            },
            res2,
            vi.fn(),
        );
        expect(res2.clearCookie).toHaveBeenCalledWith(
            "dev_refresh_token",
            expectedCookieBaseOptions,
        );

        const res3 = createMockRes();
        await devMeControllers.verifyAccountDeletion(
            {
                dev: { id: "dev-1" },
                headers: {},
                body: { otp: "123456" },
            },
            res3,
            vi.fn(),
        );
        expect(res3.clearCookie).toHaveBeenCalledWith(
            "dev_refresh_token",
            expectedCookieBaseOptions,
        );
    });
});
