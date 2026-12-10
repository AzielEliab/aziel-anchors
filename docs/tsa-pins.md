# Sectigo TSA pins

RFC 3161 tokens are requested from an ordered list. freetsa.org (`https://freetsa.org/tsr`) is first. `https://timestamp.sectigo.com` is the fallback. A plain-HTTP timestamp URL is refused. `verifyToken` keeps a reply only when its status is exactly `Granted` and the token verifies over the exact statement bytes against that authority's pinned CA. A rejected reply is never saved.

The witness log is hash-linked. A token in `anchors/tsr/<n>.tsr` is the one captured with the statement. A token in `anchors/tsr/late/<n>.tsr` was requested later, over the same statement bytes. A late token is tamper-evident evidence that those bytes existed by its `gen_time`. It does not place them at witness time. `anchors/log.jsonl` is not rewritten to pretend otherwise.

## Certificates

Sectigo certificates were fetched on 2026-12-10 over HTTP from `crt.sectigo.com` and `crt.usertrust.com`. HTTPS to those hosts aborted the TLS handshake (`sslv3 alert handshake failure`), and the HTTP URLs are the ones Sectigo publishes in Authority Information Access. The SHA-256 fingerprints below are `openssl x509 -fingerprint -sha256` of those HTTP bytes. AuditBot and AZBot each compared all four Sectigo pins to those fingerprints and reported a match. The freetsa pins are `openssl x509 -fingerprint -sha256` of `keys/freetsa-cacert.pem` and `keys/freetsa-tsa.crt`, and those files match the HTTPS originals `https://freetsa.org/files/cacert.pem` and `https://freetsa.org/files/tsa.crt`. Each SHA-256 is the certificate fingerprint, not a hash of the PEM text.

| File | What it is | Source | SHA-256 |
| --- | --- | --- | --- |
| `keys/sectigo-tsa-root-r46.pem` | Sectigo Public Time Stamping Root R46 (issuer and subject are both this root) | http://crt.sectigo.com/SectigoPublicTimeStampingRootR46.crt | `49:41:B0:01:B8:A9:7E:96:1B:78:17:C9:D9:E9:60:EC:4B:05:6B:FC:91:5A:8C:1A:AB:F6:EF:6B:3A:C0:46:A5` |
| `keys/sectigo-tsa-root-r46-usertrust.pem` | Same root, cross-certificate issued by USERTrust RSA Certification Authority. This is the certificate the token's ESS cert id hashes. The p7c also holds the root and an AAA cross-certificate; those two were not pinned. | http://crt.sectigo.com/SectigoPublicTimeStampingRootR46.p7c | `B5:3A:C1:5C:C1:AF:B6:E2:AC:06:82:8F:55:5B:B3:BF:5B:AD:8B:2B:AC:17:33:CE:4C:B7:AA:FE:72:93:56:DE` |
| `keys/sectigo-tsa-ca-r41.pem` | Sectigo Public Time Stamping CA R41, the intermediate named by the signer's AIA | http://crt.sectigo.com/SectigoPublicTimeStampingCAR41.crt | `38:B5:2F:E7:0B:DD:E4:EC:F3:4D:77:49:8D:7C:BF:E4:8E:FD:83:29:4D:CA:04:DE:01:86:8F:77:35:D2:DB:79` |
| `keys/sectigo-usertrust-rsa-ca.pem` | USERTrust RSA Certification Authority, trust anchor of the cross-certificate | http://crt.usertrust.com/USERTrustRSACertificationAuthority.crt | `E7:93:C9:B0:2F:D8:AA:13:E2:1C:31:22:8A:CC:B0:81:19:64:3B:74:9C:89:89:64:B1:74:6D:46:C3:D4:CB:D2` |

The two R46 files carry the same public key. The leaf (Sectigo Public Time Stamping Signer R37 in the token captured for the fixture) is not pinned. The signer is the certificate named by SignerInfo (issuer and serial) and the ESS signing-certificate hash, not whichever end-entity happens to be in the bag. That certificate has to be an end-entity (`CA:FALSE`) with the timeStamping extended key usage, and it has to pass `openssl verify -purpose timestampsign` through R41 and the R46 cross-certificate only. Embedding the public R37 leaf does not vouch for a signer issued by some other intermediate. A `CA:TRUE` certificate is not accepted as the signer. A chain that merely reaches USERTrust through some other intermediate is refused.

Check a Sectigo token:

```
cat keys/sectigo-tsa-ca-r41.pem keys/sectigo-tsa-root-r46-usertrust.pem > /tmp/sectigo-tsa-chain.pem
openssl ts -verify -data <statement bytes> -in <token.tsr> \
  -CAfile keys/sectigo-usertrust-rsa-ca.pem -untrusted /tmp/sectigo-tsa-chain.pem
```

That command alone trusts certificates embedded in the token and judges certificate time at the current clock. `verifyToken` also passes `-attime` to `openssl ts -verify` and to `openssl verify`. The value is the genTime inside the token: the time the TSA itself wrote, not a clock this program measured. A leaf that has since expired still verifies when it was valid at that claimed time. A leaf that was not yet valid at that claimed time is refused even if it is valid now. The signer is taken from SignerInfo and checked with `-purpose timestampsign` through the pinned files only (`openssl verify -no-CAfile -no-CApath -no-CAstore`). The CMS signature is checked with `openssl cms -verify -nointern`.

freetsa tokens use the pins already in this repo. SHA-256:

| File | SHA-256 |
| --- | --- |
| `keys/freetsa-cacert.pem` | `A6:37:9E:7C:EC:C0:5F:AA:3C:BF:07:60:13:D7:45:E3:27:BB:BA:A3:8C:0B:9A:F2:24:69:D4:70:1D:18:AA:BC` |
| `keys/freetsa-tsa.crt` | `32:E8:41:A9:5C:C1:16:41:01:FF:DE:41:29:8E:F2:FC:75:C1:C4:37:2E:F0:95:E8:8A:6B:BD:47:DF:B1:91:FC` |

A token that verifies only against the other authority's pins is refused.
