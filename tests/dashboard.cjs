const { JSDOM } = require("jsdom"),
  assert = require("node:assert/strict");
async function test() {
  const url = "http://127.0.0.1:8080";
  const dom = new JSDOM(await (await fetch(url)).text(), {
    url,
    runScripts: "dangerously",
    beforeParse(w) {
      w.fetch = (path, options) => fetch(url + path, options);
      w.HTMLDialogElement.prototype.showModal = function () {
        this.open = true;
      };
      w.HTMLDialogElement.prototype.close = function () {
        this.open = false;
      };
    },
  });
  const w = dom.window,
    $ = (id) => w.document.getElementById(id);
  const wait = async (fn) => {
    for (let i = 0; i < 50; i++) {
      if (fn()) return;
      await new Promise((r) => setTimeout(r, 50));
    }
    throw Error("timeout " + $("error").textContent);
  };
  $("key").value = process.env.ADMIN_TOKEN;
  $("signin").requestSubmit();
  await wait(() => !$("panel").hidden);
  $("scope").value = "ci";
  $("status").value = "WARN";
  $("status").onchange();
  await wait(() => $("rows").children.length === 1);
  $("rows").querySelector("button").click();
  await wait(() => $("modal").open);
  assert.ok($("content").textContent.includes("Memory"));
  $("note").value = "test ack";
  $("ack").requestSubmit();
  await wait(() => $("rows").textContent.includes("✓ ACK"));
  $("rows").querySelector("button").click();
  await wait(() => $("modal").open);
  $("undo").click();
  await wait(() => !$("rows").textContent.includes("✓ ACK"));
  console.log("PASS DOM login, site and status filters, detail, ACK and undo");
  dom.window.close();
}
test().catch((e) => {
  console.error(e);
  process.exit(1);
});
