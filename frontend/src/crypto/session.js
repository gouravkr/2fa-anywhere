const DB_NAME = 'ZeroPassDB';
const STORE_NAME = 'session';

export async function saveSessionKey(key) {
    const db = await openDB();

    const timeout = parseInt(import.meta.env.VITE_SESSION_TIMEOUT_MINUTES) || 0;

    if (timeout === 0) {
        console.warn("Storage skipped: Session timeout set to zero");
        return Promise.resolve();
    }
    return new Promise((resolve, reject) => {
        const transaction = db.transaction(STORE_NAME, 'readwrite');
        transaction.objectStore(STORE_NAME).put(key, 'masterKey');
        transaction.oncomplete = () => resolve();
        transaction.onerror = () => reject(transaction.error);
    });
}

export async function getSessionKey() {
    const db = await openDB();
    return new Promise((resolve) => {
        const transaction = db.transaction(STORE_NAME, 'readonly');
        const request = transaction.objectStore(STORE_NAME).get('masterKey');
        request.onsuccess = () => resolve(request.result);
        request.onerror = () => resolve(null);
    });
}

export async function clearSession() {
    const db = await openDB();
    return new Promise((resolve, reject) => {
        const transaction = db.transaction(STORE_NAME, 'readwrite');
        const store = transaction.objectStore(STORE_NAME);
        const clearRequest = store.clear();

        clearRequest.onsuccess = () => {
            sessionStorage.clear(); // Clear strings too
            resolve();
        };

        clearRequest.onerror = () => reject(clearRequest.error);
    });
}

function openDB() {
    return new Promise((resolve, reject) => {
        const request = indexedDB.open(DB_NAME, 1);
        request.onupgradeneeded = () => request.result.createObjectStore(STORE_NAME);
        request.onsuccess = () => resolve(request.result);
        request.onerror = () => reject(request.error);
    });
}