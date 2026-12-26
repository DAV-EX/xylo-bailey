import { Mutex } from 'async-mutex';
import { mkdir, readFile, rename, stat, unlink, writeFile } from 'fs/promises';
import { join } from 'path';
import { proto } from '../../WAProto/index.js';
import { initAuthCreds } from './auth-utils.js';
import { BufferJSON, delay } from './generics.js';
// We need to lock files due to the fact that we are using async functions to read and write files
// https://github.com/WhiskeySockets/Baileys/issues/794
// https://github.com/nodejs/node/issues/26338
// Use a Map to store mutexes for each file path
const fileLocks = new Map();
// Get or create a mutex for a specific file path
const getFileLock = (path) => {
    let mutex = fileLocks.get(path);
    if (!mutex) {
        mutex = new Mutex();
        fileLocks.set(path, mutex);
    }
    return mutex;
};
const errorCode = (error) => error?.code;
/**
 * A rename over a file an antivirus or search indexer holds open fails on Windows with EPERM / EBUSY (EACCES) for a
 * moment; retried like graceful-fs does, for about a second
 */
const renameRetrying = async (from, to) => {
    for (let attempt = 0;; attempt++) {
        try {
            return await rename(from, to);
        }
        catch (error) {
            const code = errorCode(error);
            if (attempt >= 7 || (code !== 'EPERM' && code !== 'EBUSY' && code !== 'EACCES')) {
                throw error;
            }
            await delay(10 * 2 ** attempt);
        }
    }
};
/**
 * stores the full authentication state in a single folder.
 * Far more efficient than singlefileauthstate
 *
 * Again, I wouldn't endorse this for any production level use other than perhaps a bot.
 * Would recommend writing an auth state for use with a proper SQL or No-SQL DB
 * */
export const useMultiFileAuthState = async (folder, 
/** told about a key file that does not parse (read as missing) */
logger) => {
    // upstream Baileys #2575 H7: written to a temp file renamed over the old one, so a crash mid-write leaves the old
    // file whole instead of a torn one (a torn creds.json used to read as no creds: a silent logout)
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const writeData = async (data, file) => {
        const filePath = join(folder, fixFileName(file));
        const tmpPath = `${filePath}.tmp`;
        const mutex = getFileLock(filePath);
        return mutex.runExclusive(async () => {
            try {
                await writeFile(tmpPath, JSON.stringify(data, BufferJSON.replacer));
                await renameRetrying(tmpPath, filePath);
            }
            catch (error) {
                await unlink(tmpPath).catch(() => { });
                throw error;
            }
        });
    };
    /**
     * The parsed file, or null when there is none. A read error other than a missing file is thrown, as is a file that
     * does not parse unless `tornIsMissing`
     */
    const readData = async (file, tornIsMissing = true) => {
        const filePath = join(folder, fixFileName(file));
        const mutex = getFileLock(filePath);
        return mutex.runExclusive(async () => {
            let data;
            try {
                data = await readFile(filePath, { encoding: 'utf-8' });
            }
            catch (error) {
                if (errorCode(error) === 'ENOENT') {
                    return null;
                }
                throw error;
            }
            try {
                return JSON.parse(data, BufferJSON.reviver);
            }
            catch (error) {
                if (!tornIsMissing) {
                    throw new Error(`${filePath} is corrupt (${error.message}), not starting over with new credentials`);
                }
                // a key read as missing: thrown, it would fail that session (or prekey) for good
                const message = 'auth key file does not parse, reading it as missing';
                if (logger) {
                    logger.warn({ file: filePath, error: error.message }, `${message}: ${filePath}`);
                }
                else {
                    console.warn(`${message}: ${filePath}`);
                }
                return null;
            }
        });
    };
    const removeData = async (file) => {
        try {
            const filePath = join(folder, fixFileName(file));
            const mutex = getFileLock(filePath);
            return mutex.acquire().then(async (release) => {
                try {
                    await unlink(filePath);
                }
                catch {
                }
                finally {
                    release();
                }
            });
        }
        catch { }
    };
    const folderInfo = await stat(folder).catch(() => { });
    if (folderInfo) {
        if (!folderInfo.isDirectory()) {
            throw new Error(`found something that is not a directory at ${folder}, either delete it or specify a different location`);
        }
    }
    else {
        await mkdir(folder, { recursive: true });
    }
    // '\' is a path separator on Windows, so it is escaped like '/' (upstream Baileys fa42d535de)
    const fixFileName = (file) => file?.replace(/\//g, '__')?.replace(/\\/g, '__')?.replace(/:/g, '-');
    const creds = (await readData('creds.json', false)) || initAuthCreds();
    return {
        state: {
            creds,
            keys: {
                get: async (type, ids) => {
                    const data = {};
                    await Promise.all(ids.map(async (id) => {
                        let value = await readData(`${type}-${id}.json`);
                        if (type === 'app-state-sync-key' && value) {
                            value = proto.Message.AppStateSyncKeyData.fromObject(value);
                        }
                        data[id] = value;
                    }));
                    return data;
                },
                set: async (data) => {
                    const tasks = [];
                    for (const category in data) {
                        for (const id in data[category]) {
                            const value = data[category][id];
                            const file = `${category}-${id}.json`;
                            tasks.push(value ? writeData(value, file) : removeData(file));
                        }
                    }
                    await Promise.all(tasks);
                }
            }
        },
        saveCreds: async () => {
            return writeData(creds, 'creds.json');
        }
    };
};
//# sourceMappingURL=use-multi-file-auth-state.js.map