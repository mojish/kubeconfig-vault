import { bech32, hex } from "@scure/base";

const rpId = "localhost";
const vaultName = "Kubeconfig Vault";

// Typage 0.3.1 has no public encoder for an existing WebAuthn credential.
// Its v1 identity is CBOR version, credential ID, RP ID and transport hints,
// concatenated and encoded as uppercase Bech32 without a length limit.
function cborHead(major, length) {
  const type = major << 5;
  if (length < 24) return [type | length];
  if (length <= 0xff) return [type | 24, length];
  if (length <= 0xffff) return [type | 25, length >> 8, length & 0xff];
  throw new Error("WebAuthn identity field is too large");
}

function cborText(value) {
  const bytes = new TextEncoder().encode(value);
  return [...cborHead(3, bytes.length), ...bytes];
}

function encodeIdentity(credential) {
  const id = new Uint8Array(credential.rawId);
  const transports = credential.response.getTransports?.() ?? [];
  const bytes = Uint8Array.of(1, ...cborHead(2, id.length), ...id, ...cborText(rpId),
    ...cborHead(4, transports.length), ...transports.flatMap(cborText));
  return bech32.encode("AGE-PLUGIN-FIDO2PRF-", bech32.toWords(bytes), false).toUpperCase();
}

export class EnrollmentError extends Error {}

export async function enrollSecurityKey(onCreated) {
  // A fresh user handle prevents replacement of another resident credential.
  // The suffix lets users distinguish this entry from other vault enrollments.
  const userId = crypto.getRandomValues(new Uint8Array(16));
  const label = `${vaultName} ${hex.encode(userId.subarray(0, 6))}`;
  const credential = await navigator.credentials.create({
    publicKey: {
      rp: { id: rpId, name: vaultName },
      user: { id: userId, name: label, displayName: label },
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      pubKeyCredParams: [-8, -7, -257].map(alg => ({ type: "public-key", alg })),
      authenticatorSelection: {
        authenticatorAttachment: "cross-platform",
        residentKey: "required",
        requireResidentKey: true,
        userVerification: "required",
      },
      hints: ["security-key"],
      extensions: { prf: {}, credProps: true },
      attestation: "none",
    },
  });
  if (!credential) throw new EnrollmentError("The browser did not return a security-key credential.");
  onCreated(label);

  const { prf, credProps } = credential.getClientExtensionResults();
  if (credProps?.rk === false) throw new EnrollmentError("The browser reported a non-discoverable credential. Choose a security key that supports discoverable credentials.");
  if (credential.authenticatorAttachment && credential.authenticatorAttachment !== "cross-platform") {
    throw new EnrollmentError("The browser reported a platform credential. Choose your external security key in the browser prompt.");
  }
  if (prf?.enabled !== true) throw new EnrollmentError("The browser did not report PRF support for this credential. Use a browser and security key that support WebAuthn PRF.");
  return encodeIdentity(credential);
}
