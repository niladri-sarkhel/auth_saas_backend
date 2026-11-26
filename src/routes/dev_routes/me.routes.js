import { Router } from "express";
import { devMeControllers } from "#controllers";
import { requireDevAuth } from "#middlewares"; // attach your developer access-token middleware

export const meRouter = Router();

meRouter.use(requireDevAuth);

meRouter.get("/", devMeControllers.getProfile);

meRouter.post("/email/change/request-otp", devMeControllers.requestEmailChangeOtp);
meRouter.post("/email/change/verify-otp", devMeControllers.verifyEmailChangeCurrentOtp);
meRouter.post("/email/change/add-new-email", devMeControllers.addNewEmailForChange);
meRouter.post("/email/change/verify-new-email", devMeControllers.verifyNewEmailForChange);

meRouter.post("/password/change/request-otp", devMeControllers.requestPasswordChangeOtp);
meRouter.post("/password/change/verify-and-update", devMeControllers.verifyAndUpdatePassword);

meRouter.post("/delete", devMeControllers.requestAccountDeletionOtp);
meRouter.post("/delete/verify-account-deletion", devMeControllers.verifyAccountDeletion);
meRouter.post("/delete/cancel", devMeControllers.cancelAccountDeletion);