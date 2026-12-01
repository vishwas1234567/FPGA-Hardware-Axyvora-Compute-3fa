"use strict";
/* Browser helpers for passkeys / FIDO2 (WebAuthn) and Sign-In with Ethereum.
 * Reusable in other apps: they only turn server JSON into browser calls and back. */
(function (root) {
  const b64uToBuf = (s) => {
    const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4));
    return Uint8Array.from(bin, (c) => c.charCodeAt(0)).buffer;
  };
  const bufToB64u = (buf) => {
    let s = "";
    for (const b of new Uint8Array(buf)) s += String.fromCharCode(b);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  };

  const Passkey = {
    supported() { return typeof window !== "undefined" && !!window.PublicKeyCredential && !!navigator.credentials; },

    // server "create" options -> attestation JSON for /api/webauthn/register/finish
    async create(publicKey) {
      const pk = { ...publicKey, challenge: b64uToBuf(publicKey.challenge),
                   user: { ...publicKey.user, id: b64uToBuf(publicKey.user.id) },
                   excludeCredentials: (publicKey.excludeCredentials || []).map((c) => ({ ...c, id: b64uToBuf(c.id) })) };
      const cred = await navigator.credentials.create({ publicKey: pk });
      if (!cred) throw new Error("no passkey was created");
      const r = cred.response;
      return { id: cred.id, clientDataJSON: bufToB64u(r.clientDataJSON),
               attestationObject: bufToB64u(r.attestationObject),
               transports: typeof r.getTransports === "function" ? r.getTransports() : [] };
    },

    // server "get" options -> assertion JSON for /api/webauthn/auth/finish
    async get(publicKey) {
      const pk = { ...publicKey, challenge: b64uToBuf(publicKey.challenge),
                   allowCredentials: (publicKey.allowCredentials || []).map((c) => ({ ...c, id: b64uToBuf(c.id) })) };
      const cred = await navigator.credentials.get({ publicKey: pk });
      if (!cred) throw new Error("no passkey was used");
      const r = cred.response;
      return { id: cred.id, clientDataJSON: bufToB64u(r.clientDataJSON),
               authenticatorData: bufToB64u(r.authenticatorData), signature: bufToB64u(r.signature) };
    },

    friendlyError(e) {
      if (!e) return "passkey failed";
      if (e.name === "NotAllowedError") return "The passkey request was cancelled or timed out. Try again and touch your key or confirm on your device.";
      if (e.name === "InvalidStateError") return "This authenticator is already registered to your account.";
      if (e.name === "SecurityError") return "Passkeys need https (or http://localhost) and the right site name (SHRIKE_RP_ID).";
      if (e.name === "NotSupportedError") return "This authenticator does not support the P-256 (ES256) keys this site uses.";
      return e.message || String(e);
    },
  };

  const Wallet = {
    available() { return typeof window !== "undefined" && !!window.ethereum; },

    // phones without an injected wallet: open this page inside the MetaMask app
    mobileDeepLink() { return `https://metamask.app.link/dapp/${location.host}${location.pathname}`; },

    async account() {
      const accts = await window.ethereum.request({ method: "eth_requestAccounts" });
      if (!accts || !accts.length) throw new Error("the wallet shared no account");
      const chain = parseInt(await window.ethereum.request({ method: "eth_chainId" }), 16) || 1;
      return { address: accts[0], chainId: chain };
    },

    async personalSign(message, address) {
      const hex = "0x" + Array.from(new TextEncoder().encode(message), (b) => b.toString(16).padStart(2, "0")).join("");
      return window.ethereum.request({ method: "personal_sign", params: [hex, address] });
    },

    friendlyError(e) {
      if (e && e.code === 4001) return "You rejected the request in your wallet.";
      if (e && e.code === -32002) return "Your wallet already has a request open - check the wallet window.";
      return (e && e.message) || String(e);
    },
  };

  root.Passkey = Passkey;
  root.Wallet = Wallet;
})(typeof globalThis !== "undefined" ? globalThis : this);
