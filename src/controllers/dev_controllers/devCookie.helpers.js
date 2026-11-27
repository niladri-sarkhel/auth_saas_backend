import { env } from "#config";

/**
 * Returns the shared cookie options for the developer refresh token cookie.
 */
export const getDevRefreshCookieOptions = () => ({
    httpOnly: true,
    secure: true,
    sameSite: "lax",
    path: `${env.API_PREFIX || "/api/v1"}/dev/auth`,
});

/**
 * Sets the HttpOnly developer refresh token cookie on the response.
 */
export const setDevRefreshCookie = (res, refreshToken, expiresAt) => {
    const maxAgeMs = expiresAt
        ? Math.max(0, new Date(expiresAt).getTime() - Date.now())
        : env.REFRESH_TTL_SECONDS * 1000;

    res.cookie(env.DEV_REFRESH_COOKIE_NAME, refreshToken, {
        ...getDevRefreshCookieOptions(),
        maxAge: maxAgeMs,
    });
};

/**
 * Clears the developer refresh token cookie from the browser.
 */
export const clearDevRefreshCookie = (res) => {
    res.clearCookie(env.DEV_REFRESH_COOKIE_NAME, getDevRefreshCookieOptions());
};
