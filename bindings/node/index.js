const path = require("path");
const fs = require("fs");
const koffi = require("koffi");

function resolveLibraryPath() {
  const root = path.resolve(__dirname, "..", "..");
  const candidates =
    process.platform === "win32"
      ? [path.join(root, "build", "libztai.dll"), path.join(root, "build", "ztai.dll")]
      : process.platform === "darwin"
      ? [path.join(root, "build", "libztai.dylib")]
      : [path.join(root, "build", "libztai.so")];

  const found = candidates.find((p) => fs.existsSync(p));
  if (!found) throw new Error(`ZeroTrust-AI library not found: ${candidates.join(", ")}`);
  return found;
}

const lib = koffi.load(resolveLibraryPath());

const ztai_kernel_create = lib.func("void* ztai_kernel_create(const char* master_secret)");
const ztai_kernel_destroy = lib.func("void ztai_kernel_destroy(void* kernel)");
const ztai_register_policy = lib.func("int ztai_register_policy(void* kernel, const char* action, int allow_tainted, double max_amount, int check_amount)");
const ztai_mint_token = lib.func("int ztai_mint_token(void* kernel, const char* action, const char* resource, int64_t ttl_sec, _Out_ char* out_buf, size_t buf_size)");
const ztai_enforce_execution = lib.func("int ztai_enforce_execution(void* kernel, const char* agent_id, const char* action, const char* resource, const char* token, const char* arg, int is_tainted, const char* source, double amount, _Out_ char* out_reason, size_t reason_size)");
const ztai_vault_seal = lib.func("int ztai_vault_seal(void* kernel, const char* secret, const char* action, const char* resource, _Out_ char* out_handle, size_t buf_size)");
const ztai_vault_unseal = lib.func("int ztai_vault_unseal(void* kernel, const char* handle, const char* token, const char* action, const char* resource, _Out_ char* out_secret, size_t buf_size)");
const ztai_audit_verify_integrity = lib.func("int ztai_audit_verify_integrity(void* kernel)");

class ZeroTrustKernel {
  constructor(masterSecret) {
    this.ptr = ztai_kernel_create(masterSecret);
    if (!this.ptr) throw new Error("Failed to create ZeroTrust-AI kernel");
  }
  registerPolicy(action, { allowTainted = false, maxAmount = 0, checkAmount = false } = {}) {
    if (ztai_register_policy(this.ptr, action, allowTainted ? 1 : 0, maxAmount, checkAmount ? 1 : 0) !== 0) {
      throw new Error("Failed to register policy");
    }
  }
  mintToken(action, resource, ttlSeconds = 30) {
    const buf = Buffer.alloc(512);
    if (ztai_mint_token(this.ptr, action, resource, ttlSeconds, buf, buf.length) !== 0) {
      throw new Error("Failed to mint token");
    }
    return koffi.decode(buf, "char", -1);
  }
  enforce({ agentId, action, resource, token, arg, isTainted, source, amount = 0 }) {
    const reasonBuf = Buffer.alloc(512);
    const rc = ztai_enforce_execution(
      this.ptr, agentId, action, resource, token, arg, isTainted ? 1 : 0, source, amount, reasonBuf, reasonBuf.length
    );
    if (rc !== 0) {
      throw new Error(koffi.decode(reasonBuf, "char", -1));
    }
  }
  vaultSeal(secret, allowedAction, allowedResource) {
    const buf = Buffer.alloc(128);
    if (ztai_vault_seal(this.ptr, secret, allowedAction, allowedResource, buf, buf.length) !== 0) {
      throw new Error("Vault seal failed");
    }
    return koffi.decode(buf, "char", -1);
  }
  vaultUnseal(handle, token, targetAction, targetResource) {
    const buf = Buffer.alloc(1024);
    if (ztai_vault_unseal(this.ptr, handle, token, targetAction, targetResource, buf, buf.length) !== 0) {
      throw new Error("Vault unseal blocked");
    }
    return koffi.decode(buf, "char", -1);
  }
  verifyAuditChain() {
    return ztai_audit_verify_integrity(this.ptr) === 1;
  }
  destroy() {
    if (this.ptr) {
      ztai_kernel_destroy(this.ptr);
      this.ptr = null;
    }
  }
}

module.exports = { ZeroTrustKernel };
