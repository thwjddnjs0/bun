# Security Specification (`security_spec.md`)

## 1. Data Invariants
1. Every document in `/lostItems/{itemId}` MUST belong to an authenticated, email-verified user (`ownerId == request.auth.uid`, `request.auth.token.email_verified == true`).
2. `itemId` MUST match `^[a-zA-Z0-9_-]+$` and be 1..128 chars.
3. Newly created items MUST start with `status == '보관중'` and use server-assigned `createdAt == request.time` and `updatedAt == request.time`.
4. `itemName` (1..100 chars), `category` (1..50 chars), and `foundLocation` (1..100 chars) are required non-empty strings.
5. `ownerId` and `createdAt` are immutable after creation.
6. Terminal state locking: once `status` becomes `'반환 완료'`, no further updates are permitted. Only `'보관중'` -> `'반환 완료'` transition modifying `['status', 'updatedAt']` is allowed.
7. List queries MUST scope to `resource.data.ownerId == request.auth.uid` so no user can scrape another user's records.

## 2. Dirty Dozen Payloads (Must Return PERMISSION_DENIED)
1. Unauthenticated read/list on `/lostItems`.
2. Unauthenticated create on `/lostItems/{id}`.
3. Create with `ownerId` spoofed to another user's UID (`"victim_uid"`).
4. Create with unverified email (`email_verified: false`).
5. Create with initial `status: "반환 완료"` (state shortcutting).
6. Create with extra shadow field (`isAdmin: true` or `extraField: "hack"`).
7. Create with client-backdated `createdAt` not equal to `request.time`.
8. Create with oversized `itemName` (> 100 chars) or empty `itemName` (`""`).
9. Create with invalid document ID containing special chars or > 128 chars.
10. Update attempting to modify `itemName` or `ownerId` alongside `status`.
11. Update attempting to revert `'반환 완료'` back to `'보관중'` (terminal state bypass).
12. List query without `where('ownerId', '==', uid)` filter (blanket read attempt).
