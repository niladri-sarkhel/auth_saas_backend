### batch1 features 
#### everything (refresh + access token), emailOTP based

- dev profile will have email and password only, and only one email, no contact number, no displayname, no username, no firstname, lastname, not even secondary eamil, atleast for version-1 of the app.
- so a developer will have only 2 credential : email + password
- Developer signup/signin, create app, and get development/production environment keys + allowed origins / redirect URIs

##### dev features
- signup : unique email + password, otp verfied, (email wont be registered to db unless otp is verified)
- signin : emails + password + otp (can't signin without otp)
- signout : (revoke current session/refresh token)
- Token refresh : (refresh token rotation + reuse detection) & current-user (/me) check
- otp based email and password update : 
    - email update : 
        1. dev enters the account password in the email change prompt.
        2. if the password is valid an otp is sent to the existing email. 
        3. dev sends the otp to the server, then the otp is verified, 
        4. if verification is successful then a short session of 10mins is opened for the dev to change email.
        5. dev gives new email and sends a email add request. 
        6. an verification otp is sent to the new email. 
        7. dev sends the otp from the new email for email verification.
        8. if the verification is successful then the email is changed successfully, and the email change session expires due to successful email change.
        9. if 10mins deadline is reached then the email change session is also expired, then the dev needs to start the process from the beginning. 
        5. all devices are logged out, the dev needs to signin from the beginning.
    - password update : 
        1. dev gives old password.
        2. if password matches an otp is sent to email. 
        3. dev sends the otp along with the new password.
        4. if otp is matched password is changed successfully.
        5. all devices are logged out, the dev needs to signin from the beginning.
- delete account : (enters 30-day 'deleted' state and blocks access, dev can revoke the deletion process if they want)
- get own profile only, all dev account will be private only, there is no need to have a public dev account
- otp based forget-password + reset-password (invalidates active sessions)
- standard Abuse Protection: Progressive backoff/CAPTCHA challenges, login attempt tracking, and password hashing/verification policies etc.

##### dev features
- signup
- signin 
- signout
- delete account
- get own profile
- get other public profiles
- otp based forget-password + reset-password
- standard Abuse Protection: Progressive backoff/CAPTCHA challenges, login attempt tracking, and password hashing/verification policies etc.


// src/routes/dev_routes/me.routes.js

import { Router } from "express";
import { signup, resendOtp } from "#controllers";

// all requests on these routes are protected, the devs needs to be logged in (need a valid session token) to make any requests on these routes
export const meRouter = Router();

// get : http://localhost:3000/api/v1/dev/me
meRouter.get("/", getDevProfile);

meRouter.post("/email/change/request-otp", signup);
/*
post : http://localhost:3000/api/v1/dev/me/email/change/request-otp
request body : 
{
    password: "password"
}

if password matches: server generates an otp, and invalidate existing otps, and registered the current generated on in redis, since this route will also work as resend otp, but every request / resend otp requires password. 
response body: 
{
    message: "password matched successfully, otp sent to current email", 
    ... and other things that you think appropiate for the body
}

if password does not matches:
response body: 
{
    message: "invalid password", 
    ... and other things that you think appropiate for the body
}
*/

meRouter.post("/email/change/verify-otp", signup);
/*
post : http://localhost:3000/api/v1/dev/me/email/change/verify-otp
request body : 
{
    otp: "otp"
}

if otp matches:
response body: 
{
    message: "otp verified successfully, an email change session has been started at (current time) which will expire after 10 mins at (current time + 10 mins), now enter new email", 
    ... and other things that you think appropiate for the body
}
server starts a 10 min email change session. 

if otp does not matches:
response body: 
{
    message: "invalid otp", 
    ... and other things that you think appropiate for the body
}
*/

meRouter.post("/email/change/add-new-email", signup);
/*
post : http://localhost:3000/api/v1/dev/me/email/change/add-new-email
user enters the new email in the prompt, then when the "request otp" button is pressed, the new email is sent to the server, the server (redis) registers the new email for 10 mins, an otp is sent to the new email.

* the user can request for otps multiple times during that 10 mins window, e.g. i added niladri.dev@email.com then pressed "request otp", but then instead of verifying the email, i changed my mind and want to add blue.dev@email.com and then pressed the "request otp" button again, so the old otp is removed from redis and the old otp gets invalidated, and new otp for new email is generated and sent to the new email. as long as the 10 mins session is valid the user can try multiple emails, that momen an eamil is verified by sending the otp, the session is terminated.


request body : 
{
    email: "new-email", 
    // along with the 10 mins email change session token probably, i am not sure ....
}

response body: 
{
    message: "an verification otp is sent to you new email", 
    ... and other things that you think appropiate for the body
}
*/

meRouter.post("/email/change/verify-new-email", signup);
/*
post : http://localhost:3000/api/v1/dev/me/email/change/verify-new-email
user enters the received otp from email, then when the "verify otp" button is pressed, the new email is verified.
request body : 
{
    otp: "otp"
    // along with the 10 mins email change session token probably, i am not sure ....
}

if the otp gets verified successfully, the email is chaged / updated. 
else if the otp verificatio gets failed, as long as the 10 mins windows is still opened, user can try sending new otps on the added email. the "/email/add-new-email" route.
response body: 
{
    message: "your new email verified successfully.", 
    ... and other things that you think appropiate for the body
}

when the email is changd successfully, all the sessions of that particular gets signed out and the user need to do a fresh signin again.
*/

meRouter.post("/password/change/request-otp", signup);
/*
post : http://localhost:3000/api/v1/dev/me/password/request-otp

user enters the old password in the prompt section, if the password matches, an otp is sent to the email added to the account. since the password change only one step and otp based i guess it does not need any 10 min password change session window
every /password/change/request-otp requests requires current password, and it will also work as a resend-otp route, but every request / resend otp request requires password. 

request body :
{ 
    password: "password"
}

response body :
{ 
    message: "an verification otp is sent to you email", 
}
when the email is changd successfully, all the sessions of that particular gets signed out and the user need to do a fresh signin again.
*/

meRouter.post("/password/change/verify-and-update", signup);
/*
post : http://localhost:3000/api/v1/dev/me/password/update

user enters the otp and sends to the server along with the new password, if the otp matches the password is updated, if not the client receives and invaid otp response. 

request body :
{ 
    password: "password",
    otp: "otp"
}

response body :
{ 
    message: "an verification otp is sent to you email", 
}
when the email is changd successfully, all the sessions of that particular gets signed out and the user need to do a fresh signin again.
*/

meRouter.post("/delete", getDevProfile);
/*
post : http://localhost:3000/api/v1/dev/me/delete

user enters the account password, user sends account delete request, the password goes the server, if it matches, an otp is sent to the account email.

request body :
{ 
    password: "password",
}

response body :
{ 
    message: "an verification otp is sent to you email", 
}
*/

meRouter.post("/delete/verify-account-deletion", getDevProfile);
/*
post : http://localhost:3000/api/v1/dev/me/delete/verify-account-deletion

user sends the otp, if the otp matches, account is scheduled for deletion (timestamp: current time + 30 days).

request body :
{ 
    otp: "otp"
}
*/

meRouter.post("/delete/cancel", getDevProfile);
/*
post : http://localhost:3000/api/v1/dev/me/delete/verify-account-deletion

in this state the user can signin, but can not do any account related stuffs untill the user manually cancels the deletion. if the user cancels the account deletion before the scheduled deletion time, the account is restored, otherwise it keeps in this pending deletion state, and the user can not do anything but signin, he has only one feature enabled : cancel deletion, every other features are disabled
*/

##### user features