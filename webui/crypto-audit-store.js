import { createStore } from "/js/AlpineStore.js";
import { closeModal, getModalStack } from "/js/modals.js";
import { store as chatsStore } from "/components/sidebar/chats/chats-store.js";

const GIT_URL = /^(?:https?|ssh|git):\/\/[\w.]|^[\w.][\w.-]*@[\w.][\w.-]*:(?!\/)/;

const SCOPES = [
  { id: "info", label: "Full", hint: "Every finding and the post-quantum inventory" },
  { id: "medium", label: "Focused", hint: "Medium severity and above" },
  { id: "high", label: "Urgent", hint: "Critical and high findings only" },
];

const SCOPE_NOTES = {
  medium: " Report medium severity and above.",
  high: " Report only critical and high findings.",
};

export const store = createStore("cryptoAudit", {
  target: "",
  ref: "",
  onHost: false,
  severity: "info",
  starting: false,
  scopes: SCOPES,
  sample: "https://github.com/juice-shop/juice-shop",

  get isUrl() {
    return GIT_URL.test(this.target.trim());
  },

  get prompt() {
    let target = this.target.trim() || "<folder, file or Git URL>";
    const ref = this.isUrl && this.ref.trim();
    if (ref) target += ` (branch or tag \`${ref}\`)`;
    else if (!this.isUrl && this.onHost) target += " on my computer";
    return `Use the crypto-audit skill to audit ${target} for cryptographic vulnerabilities and propose fixes.${SCOPE_NOTES[this.severity] || ""}`;
  },

  async start() {
    if (!this.target.trim() || this.starting) return;
    this.starting = true;
    try {
      const message = this.prompt;
      const ctxid = await chatsStore.newChat();
      if (!ctxid) return;
      while (getModalStack().length && (await closeModal()));
      await globalThis.sendMessage({ message, context: ctxid });
    } finally {
      this.starting = false;
    }
  },
});
