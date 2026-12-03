// src/controllers/userCookie.helpers.js

import { env } from "#config";

export const getUserRefreshCookieName = () =>
    env.REFRESH_COOKIE_NAME || "refresh_token";

export const getUserRefreshCookieOptions = () => ({
    httpOnly: true,
    secure: true,
    sameSite: "lax",
    path: `${env.API_PREFIX || "/api/v1"}/auth`,
});

export const setUserRefreshCookie = (res, refreshToken, expiresAt, ttlSeconds) => {
    const fallbackMs =
        Number(ttlSeconds || env.REFRESH_TTL_SECONDS || 604800) * 1000;
    const maxAgeMs = expiresAt
        ? Math.max(0, new Date(expiresAt).getTime() - Date.now())
        : fallbackMs;

    res.cookie(getUserRefreshCookieName(), refreshToken, {
        ...getUserRefreshCookieOptions(),
        maxAge: maxAgeMs,
    });
};

export const clearUserRefreshCookie = (res) => {
    res.clearCookie(getUserRefreshCookieName(), getUserRefreshCookieOptions());
};
