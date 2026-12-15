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
  assert.ok($("openNoc") && $("openExport"));
  assert.equal(w.sessionStorage.getItem("rustmon_token"), process.env.ADMIN_TOKEN);
  $("scope").value = "ci";
  $("problems").click();
  await wait(() => $("problems").getAttribute("aria-pressed") === "true");
  assert.equal($("status").value, "PROBLEM");
  assert.ok($("rows").children.length > 0);
  for (const badge of $("rows").querySelectorAll(".badge")) assert.notEqual(badge.textContent, "OK");
  $("status").value = "WARN";
  $("status").onchange();
  await wait(() => $("problems").getAttribute("aria-pressed") === "false" && $("rows").children.length === 1);
  $("rows").querySelector("button").click();
  await wait(() => $("modal").open);
  assert.ok($("content").textContent.includes("Memory"));
  assert.match($("sla").textContent, /Ketersediaan terukur/);
  assert.equal($("sla").querySelector("meter").max, 100);
  assert.match(w.slaReport({availability_pct:null, coverage_pct:0, unknown_seconds:86400,
    up_seconds:0, down_seconds:0, end:0}), /Belum ada data/);
  const oldForm = $("rule");
  $("warn").value = "70";
  $("crit").value = "90";
  oldForm.requestSubmit();
  await wait(() => $("rule") && $("rule") !== oldForm && $("crit").value === "90");
  const custom = $("rule");
  $("resetRule").click();
  await wait(() => $("rule") && $("rule") !== custom && $("warn").value === "");
  $("note").value = "test ack";
  $("ack").requestSubmit();
  await wait(() => $("rows").textContent.includes("✓ ACK"));
  $("rows").querySelector("button").click();
  await wait(() => $("modal").open);
  $("undo").click();
  await wait(() => !$("rows").textContent.includes("✓ ACK"));
  console.log("PASS DOM login, site and status filters, detail, ACK and undo");
  $("inbox").click();
  const unread = () => $("content").querySelector("[data-read]");
  await wait(() => $("modal").open && unread());
  const first = unread();
  first.click();
  await wait(() => !first.isConnected);
  $("modal").close();
  console.log("PASS DOM rule override, reset and mark notification read");
  $("reportsButton").click();
  await wait(()=>$("modal").open && $("reportTable"));
  assert.ok($("reportTable").textContent.includes("ci / "));
  assert.ok($("reportPrev").disabled);
  let csv;
  w.URL.createObjectURL = blob => { csv=blob; return "blob:report"; };
  w.URL.revokeObjectURL = () => {};
  w.HTMLAnchorElement.prototype.click = function() {
    assert.equal(this.download, "hwmonitoring-inventory.csv");
  };
  $("exportCsv").click();
  await wait(()=>csv);
  const content=await new Promise((resolve,reject)=>{
    const reader=new w.FileReader();
    reader.onload=()=>resolve(reader.result);
    reader.onerror=reject;
    reader.readAsText(csv);
  });
  assert.match(content,/site,host,alias/);
  assert.match(content,/"ci","test-/);
  $("modal").close();
  console.log("PASS DOM site report and inventory");
  $("showHosts").click();
  await wait(() => $("hostRows").textContent.includes("collector"));
  const collector = [...$("hostRows").children].find(
    (tr) => tr.cells[0].textContent.trim() === "collector",
  );
  collector.querySelector("button").click();
  await wait(() => $("modal").open && $("inventory"));
  assert.ok($("inventory").textContent.includes("CPU.iowait"));
  // Other discoveries (for example Swap) can still be awaiting approval.
  const extra = () =>
    [...$("inventory").children].find(
      (tr) => tr.cells[0].textContent === "CPU.iowait",
    );
  const decision = (choice) =>
    extra().querySelector('[data-choice="' + choice + '"]');
  decision("active").click();
  await wait(() => extra().cells[1].textContent === "active");
  assert.equal(decision("active"), null);
  decision("ignored").click();
  await wait(() => extra().cells[1].textContent === "ignored");
  $("modal").close();
  $("addHost").click();
  $("siteName").value = "ui";
  $("hostName").value = "ui-test-01";
  $("hostForm").requestSubmit();
  await wait(
    () => $("editHost") && $("content").textContent.includes("ui-test-01"),
  );
  $("editHost").click();
  $("managedStatus").value = "archived";
  $("hostForm").requestSubmit();
  await wait(() => $("hostRows").textContent.includes("archived"));
  console.log("PASS DOM host management and service discovery");

  $("navAllHosts").click();
  await wait(() => !$("allHostsView").hidden && $("uhRows").children.length > 0);
  const collectorRow = [...$("uhRows").children].find((tr) => tr.textContent.includes("collector"));
  assert.ok(collectorRow);
  collectorRow.click();
  await wait(() => !$("hostServicesView").hidden && $("hsRows").children.length > 0);
  $("tabInv").click();
  await wait(() => !$("hsInvWrap").hidden);
  $("toggleAside").click();
  assert.ok($("shellLayout").classList.contains("hide-aside"));
  $("globalSearch").value = "All Hosts";
  $("globalSearch").oninput();
  await wait(() => !$("searchResults").hidden && $("searchResults").textContent.includes("All Hosts"));
  console.log("PASS DOM Checkmk Ultimate All Hosts, Host Services, Inventory, Tactical Aside, Global Search");
  dom.window.close();
}
test().catch((e) => {
  console.error(e);
  process.exit(1);
});
