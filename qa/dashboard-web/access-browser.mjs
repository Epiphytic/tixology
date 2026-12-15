// Browser driver admitted only by the disposable gateway.
const fixture = document.querySelector('meta[name="qualification"]');
const scenario = fixture.dataset.case;
const token = fixture.content;
const find = id => document.getElementById(id);
const marker = "protected synthetic release";
const denied = () => /unavailable|expired|cannot be reviewed|cannot be paired|does not match/i.test(find("status").textContent);
const visible = () => !find("view").hidden && find("items").textContent.includes(marker);
let sawProtected = false;
const observer = new MutationObserver(() => { sawProtected ||= visible(); });
observer.observe(find("view"), {subtree:true, childList:true, attributes:true});

async function control(action, result = undefined) {
    const response = await fetch("/_qualification", {
        method:"POST", headers:{"Content-Type":"application/json","X-Fixture":token},
        body:JSON.stringify({action, result}),
    });
    if (!response.ok) throw new Error("fixture control failed");
}

async function until(condition) {
    const deadline = performance.now() + 14000;
    while (!condition()) {
        if (performance.now() >= deadline) {
            throw new Error("state timeout: "+find("status").textContent);
        }
        await new Promise(resolve => setTimeout(resolve,25));
    }
}

function check(condition, reason) {
    if (!condition) throw new Error(reason);
}

function review() {
    find("invitation").requestSubmit();
}

async function pair() {
    review();
    await until(() => !find("pairing").hidden || denied());
    check(!find("pairing").hidden,"pairing preview denied");
    check(find("target-project").textContent==="dashboard-access-test","wrong project shown");
    check(find("target-scope").textContent==="/task/example/","wrong scope shown");
    check(/^[0-9a-f]{64}$/.test(find("fingerprint").textContent),"missing browser fingerprint");
    check(!sawProtected && !visible(),"protected view before approval");
    find("pair").click();
    await until(() => find("status").textContent.startsWith("Access requested."));
    await control("approve");
    find("open").click();
    await until(visible);
}

try {
    check(location.hash === "", "invitation fragment remains in the URL");
    switch (scenario) {
        case "guest":
        case "wrong-origin":
            await new Promise(resolve => setTimeout(resolve,100));
            check(!visible() && (scenario !== "wrong-origin" || denied()), "public shell changed authorization");
            break;
        case "wrong-project":
        case "expired-link":
        case "consumed-link":
            review();
            await until(denied);
            check(!visible() && find("pairing").hidden, "unusable invitation revealed protected data");
            break;
        case "switch-key": {
            review();
            await until(() => !find("pairing").hidden);
            await new Promise((resolve, reject) => {
                const remove = indexedDB.deleteDatabase("tix-dashboard");
                remove.onsuccess = resolve;
                remove.onerror = remove.onblocked = reject;
            });
            const replacement = new Worker("/dashboard/client-worker.mjs", {type:"module"});
            try {
                const key = await new Promise(resolve => {
                    replacement.onmessage = ({data}) => resolve(data.value.publicKey);
                    replacement.postMessage({id:1,action:"enroll"});
                });
                check(key !== find("fingerprint").textContent, "synthetic browser key did not change");
                find("pair").click();
                await until(denied);
                check(!visible(), "a different key obtained access");
            } finally {
                replacement.terminate();
            }
            break;
        }
        case "pair":
        case "recover":
            await pair();
            break;
        case "expiry":
            await pair();
            await until(() => denied() && find("view").hidden);
            check(find("items").textContent === "", "expired view retained content");
            break;
        case "return":
            await until(visible);
            break;
        case "hidden-return":
        case "prerender-return": {
            await until(() => !find("open").hidden || visible());
            await new Promise(resolve => setTimeout(resolve,500));
            check(!sawProtected && !visible(), "background page displayed protected data");
            await control("browser-idle", 0);
            fixtureVisibility.hidden = false;
            fixtureVisibility.prerendering = false;
            document.dispatchEvent(new Event(scenario === "prerender-return" ? "prerenderingchange" : "visibilitychange"));
            await until(visible);

            if (scenario === "hidden-return") {
                window.dispatchEvent(new PageTransitionEvent("pagehide", {persisted:true}));
                fixtureVisibility.hidden = true;
                window.dispatchEvent(new PageTransitionEvent("pageshow", {persisted:true}));
                await new Promise(resolve => setTimeout(resolve,500));
                check(!visible(), "background history restoration displayed protected data");
                await control("browser-idle", 3);
                fixtureVisibility.hidden = false;
                document.dispatchEvent(new Event("visibilitychange"));
                await until(visible);
            }
            break;
        }
        case "logout":
            await until(visible);
            find("logout").click();
            check(find("view").hidden && find("items").textContent === "", "logout retained content");
            await until(() => find("status").textContent === "Signed out.");
            break;
        case "inflight":
            await until(() => !find("open").hidden);
            find("open").click();
            await until(denied);
            check(!sawProtected && find("items").textContent === "", "revoked in-flight data reached the view");
            break;
        case "forget":
            await until(() => !find("open").hidden || denied());
            find("remove").click();
            await until(() => find("status").textContent.startsWith("Browser identity forgotten."));
            check(find("view").hidden, "forgotten browser retained content");
            break;
        default: throw new Error("unknown fixture scenario");
    }
    await control("result",{scenario,ok:true,sawProtected});
} catch (error) {
    await control("result",{scenario,ok:false,error:error.message});
} finally {
    observer.disconnect();
}
