# NexaTest Labs Security Specification

## 1. Data Invariants
1. Admin operations (managing `/settings`, accepting `/clientRequests`, replying to `/helpMessages`, reading/writing `/directChats`, reading `/activities`, and listing all `/testers`) are restricted to verified Admin users (`isAdmin()`, requiring either an `/admins/{uid}` document or `request.auth.token.email == 'nexatestlabs@gmail.com' && request.auth.token.email_verified == true`).
2. Direct chat threads (`/directChats/{peerId}`) and their subcollection messages (`/directChats/{peerId}/messages/{messageId}`) are strictly restricted to `isAdmin()`.
3. Users creating a `/testers/{testerId}`, `/clientRequests/{requestId}`, `/helpMessages/{messageId}`, or `/activities/{activityId}` document must be verified (`email_verified == true`), must set `ownerId == request.auth.uid`, and cannot inject admin-only status transitions (such as `status: 'Accepted'` on client request creation or `replyText` on help message creation).
4. Document IDs (`adminId`, `settingId`, `testerId`, `requestId`, `messageId`, `peerId`, `activityId`) must pass `isValidId()` (`^[a-zA-Z0-9_-]+$`, max length 128).
5. All `createdAt` and `updatedAt` timestamps must match `request.time`, and `createdAt` + `ownerId` are immutable on update.
6. Every document write uses strict key checks (`hasAll` + `hasOnly` on create, `affectedKeys().hasOnly(...)` on update) and explicit string length limits.

## 2. Dirty Dozen Adversarial Payloads
1. Unauthenticated read/write to `/directChats/user1/messages/m1` -> `PERMISSION_DENIED`.
2. Admin email spoof where `request.auth.token.email == 'nexatestlabs@gmail.com'` and `email_verified == false` -> `PERMISSION_DENIED`.
3. Non-admin verified user attempts `list` on `/testers` or `/activities` -> `PERMISSION_DENIED`.
4. Non-admin verified user attempts `get` on another user's `/testers/{otherId}` (PII leak) -> `PERMISSION_DENIED`.
5. Verified user creates `/clientRequests/{id}` with `status: 'Accepted'` (state shortcutting) -> `PERMISSION_DENIED`.
6. Verified user updates their own `/clientRequests/{id}` to `status: 'Accepted'` -> `PERMISSION_DENIED`.
7. Verified user creates `/testers/{id}` with `ownerId` set to another user's UID (identity spoofing) -> `PERMISSION_DENIED`.
8. Verified user creates `/testers/{id}` with a ghost field `isAdmin: true` (shadow field attack) -> `PERMISSION_DENIED`.
9. Verified user updates `/helpMessages/{id}` to inject `replyText` (admin-only field) -> `PERMISSION_DENIED`.
10. Attacker passes 1MB junk document ID to `/clientRequests/{giantId}` (ID poisoning) -> `PERMISSION_DENIED`.
11. Verified user writes `/directChats/peer1/messages/m1` without parent `/directChats/peer1` existing (Master Gate bypass) or without admin role -> `PERMISSION_DENIED`.
12. Verified user updates `/clientRequests/{id}` after it reached terminal status `'Accepted'` -> `PERMISSION_DENIED`.
