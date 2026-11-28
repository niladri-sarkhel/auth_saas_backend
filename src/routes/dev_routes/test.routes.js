import express from "express";
import { testController } from "#controllers";
import { requireDevAuth } from "#middlewares"; // attach your developer access-token middleware

export const testRouter = express.Router();

testRouter
    .use(requireDevAuth)
    .get("/ping", testController.ping)
    .get("/db", testController.dbTest)
    .post("/test-email", testController.sendTestEmail)