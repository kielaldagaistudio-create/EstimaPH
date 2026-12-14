# Security Specification — EstimaPH

## 1. Data Invariants
1. Every `/projects/{projectId}` document must have an `ownerId` equal to `request.auth.uid` on creation, and `ownerId` is immutable.
2. Every `/projects/{projectId}/items/{itemId}` BOQ line item cannot exist without an existing parent `/projects/{projectId}` document owned by `request.auth.uid`, and `projectId` must match the path parameter and remain immutable.
3. Every `/users/{userId}/priceBook/{priceId}` document must have `ownerId == userId == request.auth.uid`.
4. All writes require an authenticated user with `request.auth.token.email_verified == true`.
5. All document IDs (`projectId`, `itemId`, `userId`, `priceId`) must match `^[a-zA-Z0-9_\-]+$` and be `<= 128` characters.
6. All `createdAt` and `updatedAt` timestamps must strictly equal `request.time`; `createdAt` is immutable on update.
7. All numeric costs, quantities, and percentages must fall within explicit non-negative bounds.

## 2. Adversarial Test Payloads ("Dirty Dozen")
1. **Unauthenticated project create**: `auth = null` -> `PERMISSION_DENIED`.
2. **Unverified email create**: `auth.token.email_verified = false` -> `PERMISSION_DENIED`.
3. **Identity spoofing on create**: `ownerId: "victim-uid"` when `auth.uid = "attacker"` -> `PERMISSION_DENIED`.
4. **Shadow/ghost field injection**: project payload with extra key `isAdmin: true` -> `PERMISSION_DENIED`.
5. **Path ID poisoning**: `projectId = "../../etc/passwd"` or 200-char string -> `PERMISSION_DENIED`.
6. **Client-forged timestamp**: `createdAt: Timestamp(2020-01-01)` != `request.time` -> `PERMISSION_DENIED`.
7. **Cross-user project read/list**: `list /projects` without `where('ownerId', '==', uid)` -> `PERMISSION_DENIED`.
8. **Orphaned BOQ item write**: creating `/projects/nonexistent/items/item1` -> `PERMISSION_DENIED`.
9. **Cross-tenant BOQ item write**: creating `/projects/victimProject/items/item1` where parent project is owned by `victim` -> `PERMISSION_DENIED`.
10. **Immutable field tampering on update**: updating `ownerId` or `createdAt` or `projectId` -> `PERMISSION_DENIED`.
11. **Negative / poisoned numeric value**: `quantity: -50` or `materialUnitCost: "free"` -> `PERMISSION_DENIED`.
12. **Cross-user priceBook access**: reading or writing `/users/victimUid/priceBook/cement` -> `PERMISSION_DENIED`.
