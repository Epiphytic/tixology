// Shares the key database's transaction boundary. This record holds only the
// public target selector and never implies that its read grant still exists.
const SLOT = "viewer-target";

export async function selection(write) {
    const db = await new Promise((resolve, reject) => {
        const request = indexedDB.open("tix-dashboard", 1);
        request.onupgradeneeded = () => request.result.createObjectStore("keys");
        request.onsuccess = () => resolve(request.result);
        request.onerror = request.onblocked = () => reject(new Error("dashboard storage unavailable"));
    });
    try {
        return await new Promise((resolve, reject) => {
            const tx = write === undefined ? db.transaction("keys", "readonly")
                : db.transaction("keys", "readwrite", {durability: "strict"});
            tx.onerror = tx.onabort = () => reject(new Error("dashboard storage unavailable"));
            const store = tx.objectStore("keys");
            const request = write === undefined ? store.get(SLOT)
                : write === null ? store.delete(SLOT) : store.put(write, SLOT);
            tx.oncomplete = () => resolve(request.result);
        });
    } finally {
        db.close();
    }
}
