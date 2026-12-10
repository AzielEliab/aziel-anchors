# Sectigo TSA pins

RFC 3161 tokens are requested from an ordered list. freetsa.org (`https://freetsa.org/tsr`) is first. `https://timestamp.sectigo.com` is the fallback. A plain-HTTP timestamp URL is refused. `verifyToken` keeps a reply only when its status is exactly `Granted` and the token verifies over the exact statement bytes against that authority's pinned CA. A rejected reply is never saved.

The witness log is hash-linked. A token in `anchors/tsr/<n>.tsr` is the one captured with the statement. A token in `anchors/tsr/late/<n>.tsr` was requested later, over the same statement bytes. A late token is tamper-evident evidence that those bytes existed by its `gen_time`. It does not place them at witness time. `anchors/log.jsonl` is not rewritten to pretend otherwise.

## Certificates

Fetched 2026-12-10 from Sectigo's published CRT hosts. `https://crt.sectigo.com` and `https://crt.usertrust.com` aborted the TLS handshake (`sslv3 alert handshake failure`) from this environment, so the bytes are the HTTP objects Sectigo names in its own Authority Information Access and CRT repository. Each file's SHA-256 is the certificate fingerprint (`openssl x509 -fingerprint -sha256`), not a hash of the PEM text.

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

That command alone trusts certificates embedded in the token. `verifyToken` takes the signer from SignerInfo, checks that exact certificate with `-purpose timestampsign` through the pinned files only (`openssl verify -no-CAfile -no-CApath -no-CAstore`), and checks the CMS signature with `openssl cms -verify -nointern` so a different embedded certificate cannot satisfy it.

freetsa tokens keep using `keys/freetsa-cacert.pem` and `keys/freetsa-tsa.crt`. A token that verifies only against the other authority's pins is refused.
