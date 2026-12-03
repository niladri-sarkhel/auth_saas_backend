// src/routes/auth.routes.js

import { Router } from "express";
import { resolveTenant } from "#middlewares";
import {
    forgotPassword,
    getAuthConfig,
    refresh,
    requestMagicLink,
    requestPasswordlessOtp,
    resendOtp,
    resetPassword,
    signin,
    signout,
    signup,
    verifyEmail,
    verifyMagicLink,
    verifyPasswordlessOtp,
    verifySigninOtp,
} from "#controllers";

export const authRouter = Router();

authRouter.use(resolveTenant);

// Public tenant auth config (drives SDK & UI components)
authRouter.get("/config", getAuthConfig);

// Signup (Password + Email OTP)
authRouter.post("/signup", signup);
authRouter.post("/signup/request-otp", signup);
authRouter.post("/verify-email", verifyEmail);
authRouter.post("/signup/verify-otp", verifyEmail);

// Signin (Password or 2-step Password -> OTP)
authRouter.post("/signin", signin);
authRouter.post("/signin/verify-otp", verifySigninOtp);

// Passwordless Email OTP
authRouter.post("/otp/request", requestPasswordlessOtp);
authRouter.post("/otp/verify", verifyPasswordlessOtp);

// Passwordless Magic Link
authRouter.post("/magic-link/request", requestMagicLink);
authRouter.post("/magic-link/verify", verifyMagicLink);

// Refresh (HttpOnly cookie only) & Signout
authRouter.post("/refresh", refresh);
authRouter.post("/signout", signout);

// OTP Resend & Password Recovery
authRouter.post("/resend-otp", resendOtp);
authRouter.post("/forgot-password", forgotPassword);
authRouter.post("/reset-password", resetPassword);
