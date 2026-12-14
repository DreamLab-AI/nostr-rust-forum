# Member access and private sign-in

## Join a zone

Open the invite and sign in with your existing account if you have one.
Creating an account generates a different key even if you enter the same name.

For a new account, enter a display name and save the private sign-in link in a
password manager. Anyone with that link can use the account. Never put it in
chat, support tickets, logs or screenshots. The forum reads the key from the
URL fragment and clears it. Copying the link is optional. Continue returns you
to the invitation. The browser retains its existing sign-in preference.

## Manage member keys

In **Admin → Members → Active Users**, expand **Linked keys** to see earlier
keys that still have whitelist entries. Public aliases come from the relay.
**Merge into user group** groups two entries for administrators only. Pick the
current account by its key and press **Merge**. Use **Remove from group** to
undo a manual grouping. Grouping leaves authorship, permissions, and every key
unchanged. Review access on each key separately. An identical name alone
never links two keys.

## Deliver encrypted access

An admin creates a zone invite in **Members → Invites**. Treat it as a bearer
link. Use one redemption per recipient. The auth worker reserves one use and
records membership in a transaction. Both registration and signed redemption
use this path. A failed whitelist merge leaves a reservation that the same
account can retry while the invite remains valid.

The issuing admin's browser checks the auth worker for completed redemptions
on sign-in and every minute while connected. It checks current membership,
agent eligibility, key history limits, and rotation exclusions before sending
encrypted grants. A local signer sends automatically. With a signing extension
use **Send keys to invitees** and approve the signing requests. The issuer must
hold the key. When offline, delivery waits. A different authorised key holder
can verify the recipient in **Admin → Encryption** and use **Approve & send key**.
Use this for pre-upgrade redemptions too. Revoking the invite stops future
redemptions. To withdraw existing access, remove membership and rotate the key.

## Deployment

Deploy the auth worker first, then the forum client. On first use the worker
creates two additive tables, `invite_fulfilment` and `admin_user_groups`.
It batches setup and retries unsuccessful bootstraps. CORS preflight skips
database setup. No zone secret is stored by the worker. For rollback restore
the previous client and worker, leaving the additional tables in place.
