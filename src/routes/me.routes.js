// src/routes/me.routes.js

import { Router } from "express";
import { resolveTenant, requireUserAuth } from "#middlewares";
import { userMeControllers, userSessionsControllers } from "#controllers";

export const userMeRouter = Router();

userMeRouter.use(resolveTenant);
userMeRouter.use(requireUserAuth);

// =========================================================================
// Batch 3: Profile, Username, Emails, Phone, Password & Deletion
// =========================================================================
userMeRouter.get("/", userMeControllers.getOwnProfile);
userMeRouter.patch("/profile", userMeControllers.updateProfile);
userMeRouter.patch("/username", userMeControllers.updateUsername);

// Primary email change (uses x-email-change-token header)
userMeRouter.post("/email/change/request-otp", userMeControllers.requestEmailChangeOtp);
userMeRouter.post("/email/change/verify-otp", userMeControllers.verifyEmailChangeCurrentOtp);
userMeRouter.post("/email/change/add-new-email", userMeControllers.addNewEmailForChange);
userMeRouter.post("/email/change/verify-new-email", userMeControllers.verifyNewEmailForChange);

// Secondary & recovery emails
userMeRouter.post("/emails/request-otp", userMeControllers.requestExtraEmailOtp);
userMeRouter.post("/emails/verify", userMeControllers.verifyExtraEmail);
userMeRouter.delete("/emails/:emailType", userMeControllers.removeExtraEmail);

// Contact phone (verified via email OTP)
userMeRouter.post("/phone/request-otp", userMeControllers.requestPhoneOtp);
userMeRouter.post("/phone/verify", userMeControllers.verifyPhone);
userMeRouter.delete("/phone", userMeControllers.removePhone);

// Voluntary password change
userMeRouter.post("/password/change/request-otp", userMeControllers.requestPasswordChangeOtp);
userMeRouter.post("/password/change/verify-and-update", userMeControllers.verifyAndUpdatePassword);

// Account deletion (30-day grace window) & cancel
userMeRouter.post("/delete/request-otp", userMeControllers.requestAccountDeletionOtp);
userMeRouter.post("/delete/verify", userMeControllers.verifyAccountDeletion);
userMeRouter.post("/delete/cancel", userMeControllers.cancelAccountDeletion);

// =========================================================================
// Batch 4: Centralized Sessions, Audit History & Security Notifications
// =========================================================================
userMeRouter.get("/sessions", userSessionsControllers.listActiveSessions);
userMeRouter.delete("/sessions/others", userSessionsControllers.revokeOtherSessions);
userMeRouter.delete("/sessions/:sessionId", userSessionsControllers.revokeSession);
userMeRouter.delete("/sessions", userSessionsControllers.revokeAllSessions);

userMeRouter.get("/audit-logs", userSessionsControllers.listAuditLogs);

userMeRouter.get("/notifications", userSessionsControllers.listNotifications);
userMeRouter.post("/notifications/read-all", userSessionsControllers.markAllNotificationsRead);
userMeRouter.patch(
    "/notifications/:notificationId/read",
    userSessionsControllers.markNotificationRead,
);
