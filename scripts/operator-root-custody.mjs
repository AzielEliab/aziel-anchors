// AZRT-OPERATOR-ROOT-1.0 custody status. Reads the published pin. Does not generate a key,
// does not write keys/operator-root.json, and does not authorize a rotation.
// While public_key is null, every rotation stays WITNESS-ROTATION-NO-ROOT.
// The owner decision is docs/operator-root-custody.md.
import { loadPinnedRoot } from "./witness-rotation.mjs";

export const OWNER_DECISION = "needs owner decision";

export function operatorRootCustodyStatus(rootPub = loadPinnedRoot()) {
  const pinned = typeof rootPub === "string" && rootPub.trim().length > 0;
  return {
    spec: "AZRT-OPERATOR-ROOT-1.0",
    public_key: pinned ? rootPub.trim() : null,
    rotation_code: pinned ? "ROOT-PINNED" : "WITNESS-ROTATION-NO-ROOT",
    decision: pinned ? "pinned" : OWNER_DECISION,
    generates_keys: false,
  };
}
