# Change rules (`app/core/changes.py`)

Every scan is compared with the **last finished scan of the same domain and the same data origin**
(demo is never compared with live). Scanning the same data twice gives **no** alerts.

| Alert | Severity | When |
|---|---|---|
| NEW_ASSET | MEDIUM | a hostname that was not there before |
| NEW_SERVICE | HIGH | a port that was not open before |
| CHANGED_SERVICE | MEDIUM | same host and port, different product or version |
| SECURITY_HEADER | LOW / MEDIUM | HSTS was turned on (good) / turned off (bad) |
| NEW_CERTIFICATE | MEDIUM / HIGH | a certificate we did not see before (HIGH if it is not for our names) |
| NEW_LOOKALIKE | HIGH | a new lookalike that already exists |
| LOOKALIKE_EVIDENCE | HIGH | a lookalike got more evidence (UNVERIFIED -> EXISTS -> REPORTED) |
| DOMAIN_REPORTED | as the finding | our own domain appeared in a threat feed |
| RISK_INCREASED | as the finding | a finding moved to a higher severity |
| REMOVED_ASSET / REMOVED_SERVICE | LOW | gone, and every source that reported it worked this time |
| UNCONFIRMED | LOW | gone, but its source was down -> we do not claim it was removed |

The last rule matters: "a source did not answer" is not the same as "the server was shut down".
