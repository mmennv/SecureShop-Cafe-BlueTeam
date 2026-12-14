# Lab 7 authorization

Open **Admin → Authorization lab** in the seeded demo. The page sends every requested share through the server’s policy engine. The six policy decisions and final response are produced on the server. Real users and orders use their existing local role and ownership boundary. The demonstration uses fixed café fixtures and stores permitted reader grants per signed-in administrator.

| Action | Models and reasons |
|---|---|
| View or manage Admin pages and audit | RBAC grants shop management to Admin; PBAC permits the Admin role centrally. The HTTP handler is the PEP. |
| Read a receipt | RBAC grants authenticated customer permissions to User and inherited Admin; DAC permits only the owner. The owner-filtered SQL also enforces this boundary. |
| Read a café recipe | DAC requires owner or reader grant; MAC compares classification and clearance; inherited RBAC grants café workers read; ABAC requires the same department and on-duty café hours. |
| Edit a café recipe | DAC requires the owner; MAC requires clearance equal to the label to enforce both no read-up and no write-down; RBAC and ABAC require the action and proper work context. The example evaluates the write. |
| Share a café record | DAC requires the owner; MAC checks both parties’ clearance; RBAC grants sharing to the manager; PBAC checks that the recipient is distinct. A final allow is required before storing the grant. |
| Approve a supplier record | MAC checks clearance. RBAC and PBAC require an eligible manager other than the author. The example evaluates the approval. |
| View a training document | RBAC grants the action. ReBAC follows employee membership to a team with view access to the parent training folder. |

`authorization.py` returns `ALLOW`, `DENY` or `NOT_APPLICABLE`. One denial wins. At least one grant and zero denials are required. Unknown permissions and missing principals fail closed.

Try the recipe share, then check that the barista’s on-duty read is allowed. The lower-clearance supplier-pricing share returns HTTP 403 and leaves the grant table unchanged. The automated suite also checks off-duty reads, write-down, approval separation, department relationships, Admin isolation, ownership and policy conflict. The policy page does not impersonate customer sessions.
