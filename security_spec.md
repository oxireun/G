# Security Specification: Roblox Script Locker Rules

This document specifies the Data Invariants, adversarial test payloads, and verification requirements for the Oxireun Roblox Script Source Locker database rules.

## 1. Data Invariants

1. **User Identity Isolation**: A User profile (`users/{userId}`) can only be created, read, or modified by the authenticated user whose `request.auth.uid` matches the `userId` in the path. No other user can view or alter client profiles.
2. **Authorized Ownership**: Only the original creator/owner of a script (`scripts/{scriptId}`) can modify or delete that script document if an `ownerId` is present.
3. **Immutable Fields**:
   - `createdAt` timestamp is set exactly once upon creation to the server timestamp (`request.time`) and is immutable during updates.
   - `ownerId` (if set) is immutable during updates.
4. **Denial of Wallet (DoW) Protection**: Length limits on string inputs to prevent resource exhaustion attacks (e.g., maximum script titles or custom headers).

## 2. The "Dirty Dozen" Payloads (Adversarial Tests)

Here are the 12 payloads representing bypass vectors and malicious attempts that must be denied.

1. **Payload 1: User Profile Hijacking**
   Attempting to create `users/victimUID` with an attacker's credentials.
   *Result*: Denied.

2. **Payload 2: User Email Spoofing**
   Registering a user with `request.auth.token.email_verified` as `false` to claim a sensitive admin profile.
   *Result*: Denied.

3. **Payload 3: Script Theft (Unauthorized Edit)**
   An authenticated user `attackerUID` trying to edit `scripts/script123` where `ownerId` is `victimUID`.
   *Result*: Denied.

4. **Payload 4: Anonymous Overwrite of Authenticated Script**
   An unauthenticated or anonymous user trying to update a script owned by an authenticated user.
   *Result*: Denied.

5. **Payload 5: Backdating Script Creation**
   Setting `createdAt` in the payload to a date in the past (e.g., `2020-01-01`) instead of `request.time`.
   *Result*: Denied.

6. **Payload 6: Modification of Immutable Owner**
   Changing the `ownerId` of an existing script to transfer ownership to another user.
   *Result*: Denied.

7. **Payload 7: Denial of Wallet Payload - Excessive ID Size**
   Injecting a 2KB junk string as the document ID for a new script.
   *Result*: Denied.

8. **Payload 8: Value Poisoning - Script Code Hijack**
   Updating a script while trying to set additional random keys or fields (Ghost Fields).
   *Result*: Denied.

9. **Payload 9: PII Read Leak**
   Attacker trying to do a blanket get of another user's profile which contains their private email.
   *Result*: Denied.

10. **Payload 10: State Bypass (Null Verification)**
    Attempting to bypass security blocks by sending blank/corrupted script structures missing mandatory fields.
    *Result*: Denied.

11. **Payload 11: Spoofed Server Timestamp**
    Creating a script with the client's clock time instead of aligning with `request.time`.
    *Result*: Denied.

12. **Payload 12: Blanket Un-filtered Collection Scan**
    Running a collection group query on `users` without verifying ownership filters.
    *Result*: Denied.
