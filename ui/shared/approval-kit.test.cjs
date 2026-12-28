// Offline checks for the approval client shared by all three pages.
// Run from the repo root with node --test ui/shared/approval-kit.test.cjs.
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const { test } = require("node:test");
const vm = require("node:vm");

const source = readFileSync(join(__dirname, "approval-kit.js"), "utf8");
const contract = "approvals.example.testnet";
const session = {
  accountId: "reviewer.example.testnet",
  principal: { role: "approver", account_id: "reviewer.example.testnet" }
};
const pending = {
  request_id: 7, agent_account_id: "agent.example.testnet",
  status: "pending", action: "Review item A\nCheck the exact text ✓"
};

function fixture({ request = pending, codeOk = true, failure } = {}) {
  const sent = [];
  const reads = [];
  const wallet = {
    async signAndSendTransaction(tx) {
      sent.push(structuredClone(tx));
      if (failure) throw failure;
      return { transaction: { hash: "test-receipt" } };
    }
  };
  const connector = { async wallet() { return wallet; } };
  const window = {};
  vm.runInNewContext(source, {
    window, AbortSignal, TextDecoder, btoa, Error,
    setTimeout: callback => queueMicrotask(callback),
    async fetch(url, options) {
      assert.equal(url, "https://rpc.invalid");
      const { method, params } = JSON.parse(options.body);
      assert.equal(method, "query");
      assert.equal(params.finality, "final");
      assert.equal(params.account_id, contract);
      assert.equal(params.method_name, "get_request");
      reads.push(JSON.parse(atob(params.args_base64)));
      const state = { ...request };
      if (sent.length) {
        state.status = sent[0].actions[0].params.methodName === "approve" ? "approved" : "rejected";
      }
      const result = Array.from(new TextEncoder().encode(JSON.stringify(state)));
      return { ok: true, async json() { return { result: { result } }; } };
    }
  });
  const kit = window.ApprovalKit;
  const client = kit.client({ contract, rpc: "https://rpc.invalid", codeOk });
  return {
    kit, sent, reads,
    decide: kind => client.decide(connector, session, kind, pending.request_id, pending.action)
  };
}

for (const kind of ["approve", "reject"]) {
  test(kind + " sends one zero-deposit call and reads the decision at finality", async () => {
    const { decide, sent, reads } = fixture();
    const out = await decide(kind);
    assert.equal(out.hash, "test-receipt");
    assert.equal(out.request.status, kind === "approve" ? "approved" : "rejected");
    assert.deepEqual(reads, [{ request_id: 7 }, { request_id: 7 }]);
    const args = kind === "approve" ? { request_id: 7, action: pending.action } : { request_id: 7 };
    assert.deepEqual(sent, [{
      receiverId: contract,
      actions: [{
        type: "FunctionCall",
        params: { methodName: kind, args, gas: "30000000000000", deposit: "0" }
      }]
    }]);
  });
}

test("a closed wallet can have submitted the transaction", async () => {
  const failure = new Error("Wallet closed");
  const { kit, sent, decide } = fixture({ failure });
  await assert.rejects(decide("approve"), failure);
  assert.equal(sent.length, 1);
  assert.equal(kit.isCancel(failure), true);
  assert.match(kit.cancelText(failure), /refresh/i);
  assert.doesNotMatch(kit.cancelText(failure), /nothing was signed/i);
});

test("an explicit refusal is distinct from losing the wallet response", () => {
  const { kit } = fixture();
  assert.equal(kit.isCancel("User rejected"), true);
  assert.equal(kit.cancelText("User rejected"), "Nothing was signed.");
  assert.equal(kit.isCancel(new Error("RPC HTTP 500")), false);
});

for (const [reason, options, expected] of [
  ["unexpected contract code", { codeOk: false }, /code hash/],
  ["changed action", { request: { ...pending, action: "A different item" } }, /action changed/],
  ["settled request", { request: { ...pending, status: "rejected" } }, /no longer pending/],
  ["own request", { request: { ...pending, agent_account_id: session.accountId } }, /different accounts/]
]) {
  test(reason + " blocks approval before prompting the wallet", async () => {
    const { decide, sent } = fixture(options);
    await assert.rejects(decide("approve"), expected);
    assert.deepEqual(sent, []);
  });
}
