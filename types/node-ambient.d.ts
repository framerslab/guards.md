// Zero-dependency ambient declarations for Node 22 built-in modules and Web globals
// so `tsc --noEmit` runs in CI without requiring `node_modules` or `@types/node`.

interface Error {
  [key: string]: any;
}

interface ObjectConstructor {
  entries<T = any>(o: { [s: string]: T } | ArrayLike<T>): [string, T][];
  values<T = any>(o: { [s: string]: T } | ArrayLike<T>): T[];
}

interface SetConstructor {
  new <T = any>(values?: readonly T[] | Iterable<T> | null): Set<T>;
}

interface MapConstructor {
  new <K = any, V = any>(entries?: readonly (readonly [K, V])[] | Iterable<readonly [K, V]> | null): Map<K, V>;
}

interface ArrayConstructor {
  from<T = any>(iterable: Iterable<T> | ArrayLike<T>): T[];
  from<T = any, U = any>(iterable: Iterable<T> | ArrayLike<T>, mapfn: (v: T, k: number) => U, thisArg?: any): U[];
}

interface PromiseConstructor {
  new <T = any>(executor: (resolve: (value?: T | PromiseLike<T>) => void, reject: (reason?: any) => void) => void): Promise<T>;
}

interface JSON {
  parse(text: string, reviver?: (this: any, key: string, value: any, context?: { source: string }) => any): any;
  rawJSON?(text: string): any;
  isRawJSON?(value: any): boolean;
}

interface ImportMeta {
  url: string;
  dirname: string;
  filename: string;
  resolve(specifier: string, parent?: string): string;
  [key: string]: any;
}

interface ReadableStream<R = any> {
  readonly locked: boolean;
  cancel(reason?: any): Promise<void>;
  getReader(options?: any): any;
  pipeThrough<T = any>(transform: { writable: WritableStream<R>; readable: ReadableStream<T> }, options?: any): ReadableStream<T>;
  pipeTo(destination: WritableStream<R>, options?: any): Promise<void>;
  tee(): [ReadableStream<R>, ReadableStream<R>];
  values(options?: any): AsyncIterableIterator<R>;
  [Symbol.asyncIterator](): AsyncIterableIterator<R>;
}
declare var ReadableStream: {
  prototype: ReadableStream;
  new <R = any>(underlyingSource?: any, strategy?: any): ReadableStream<R>;
  from?<T = any>(asyncIterable: Iterable<T> | AsyncIterable<T>): ReadableStream<T>;
};

interface WritableStream<W = any> {
  readonly locked: boolean;
  abort(reason?: any): Promise<void>;
  close(): Promise<void>;
  getWriter(): any;
}
declare var WritableStream: {
  prototype: WritableStream;
  new <W = any>(underlyingSink?: any, strategy?: any): WritableStream<W>;
};

interface TransformStream<I = any, O = any> {
  readonly readable: ReadableStream<O>;
  readonly writable: WritableStream<I>;
}
declare var TransformStream: {
  prototype: TransformStream;
  new <I = any, O = any>(transformer?: any, writableStrategy?: any, readableStrategy?: any): TransformStream<I, O>;
};

interface Headers {
  append(name: string, value: string): void;
  delete(name: string): void;
  get(name: string): string | null;
  has(name: string): boolean;
  set(name: string, value: string): void;
  forEach(callbackfn: (value: string, key: string, parent: Headers) => void, thisArg?: any): void;
  entries(): IterableIterator<[string, string]>;
  keys(): IterableIterator<string>;
  values(): IterableIterator<string>;
  [Symbol.iterator](): IterableIterator<[string, string]>;
}
declare var Headers: {
  prototype: Headers;
  new (init?: any): Headers;
};

interface Request {
  readonly method: string;
  readonly url: string;
  readonly headers: Headers;
  readonly body: ReadableStream<Uint8Array> | null;
  readonly bodyUsed: boolean;
  readonly signal: AbortSignal;
  clone(): Request;
  arrayBuffer(): Promise<ArrayBuffer>;
  blob(): Promise<Blob>;
  json(): Promise<any>;
  text(): Promise<string>;
  [key: string]: any;
}
declare var Request: {
  prototype: Request;
  new (input: any, init?: any): Request;
};

interface Response {
  readonly ok: boolean;
  readonly redirected: boolean;
  readonly status: number;
  readonly statusText: string;
  readonly headers: Headers;
  readonly url: string;
  readonly body: ReadableStream<Uint8Array> | null;
  readonly bodyUsed: boolean;
  clone(): Response;
  arrayBuffer(): Promise<ArrayBuffer>;
  blob(): Promise<Blob>;
  json(): Promise<any>;
  text(): Promise<string>;
  [key: string]: any;
}
declare var Response: {
  prototype: Response;
  new (body?: any, init?: any): Response;
  error(): Response;
  json(data: any, init?: any): Response;
  redirect(url: string | URL, status?: number): Response;
};

interface Blob {
  readonly size: number;
  readonly type: string;
  arrayBuffer(): Promise<ArrayBuffer>;
  bytes(): Promise<Uint8Array>;
  slice(start?: number, end?: number, contentType?: string): Blob;
  stream(): ReadableStream<Uint8Array>;
  text(): Promise<string>;
}
declare var Blob: {
  prototype: Blob;
  new (blobParts?: any[], options?: any): Blob;
};

interface File extends Blob {
  readonly lastModified: number;
  readonly name: string;
}
declare var File: {
  prototype: File;
  new (fileBits: any[], fileName: string, options?: any): File;
};

interface URL {
  hash: string;
  host: string;
  hostname: string;
  href: string;
  readonly origin: string;
  password: string;
  pathname: string;
  port: string;
  protocol: string;
  search: string;
  readonly searchParams: URLSearchParams;
  username: string;
  toString(): string;
  toJSON(): string;
}
declare var URL: {
  prototype: URL;
  new (url: string | URL, base?: string | URL): URL;
  canParse?(url: string | URL, base?: string | URL): boolean;
};

interface URLSearchParams {
  readonly size: number;
  append(name: string, value: string): void;
  delete(name: string, value?: string): void;
  get(name: string): string | null;
  getAll(name: string): string[];
  has(name: string, value?: string): boolean;
  set(name: string, value: string): void;
  sort(): void;
  toString(): string;
  forEach(callbackfn: (value: string, key: string, parent: URLSearchParams) => void, thisArg?: any): void;
  entries(): IterableIterator<[string, string]>;
  keys(): IterableIterator<string>;
  values(): IterableIterator<string>;
  [Symbol.iterator](): IterableIterator<[string, string]>;
}
declare var URLSearchParams: {
  prototype: URLSearchParams;
  new (init?: any): URLSearchParams;
};

interface TextEncoder {
  readonly encoding: string;
  encode(input?: string): Uint8Array;
  encodeInto(source: string, destination: Uint8Array): { read: number; written: number };
}
declare var TextEncoder: {
  prototype: TextEncoder;
  new (): TextEncoder;
};

interface TextDecoder {
  readonly encoding: string;
  readonly fatal: boolean;
  readonly ignoreBOM: boolean;
  decode(input?: AllowSharedBufferSource, options?: { stream?: boolean }): string;
}
type AllowSharedBufferSource = ArrayBuffer | SharedArrayBuffer | ArrayBufferView;
declare var TextDecoder: {
  prototype: TextDecoder;
  new (label?: string, options?: { fatal?: boolean; ignoreBOM?: boolean }): TextDecoder;
};

interface AbortSignal {
  readonly aborted: boolean;
  readonly reason: any;
  throwIfAborted(): void;
  addEventListener(type: string, listener: any, options?: any): void;
  removeEventListener(type: string, listener: any, options?: any): void;
}
declare var AbortSignal: {
  prototype: AbortSignal;
  abort(reason?: any): AbortSignal;
  timeout(milliseconds: number): AbortSignal;
  any?(signals: AbortSignal[]): AbortSignal;
};

interface AbortController {
  readonly signal: AbortSignal;
  abort(reason?: any): void;
}
declare var AbortController: {
  prototype: AbortController;
  new (): AbortController;
};

interface Buffer extends Uint8Array {
  toString(encoding?: string, start?: number, end?: number): string;
  equals(otherBuffer: Uint8Array): boolean;
  write(string: string, offset?: number, length?: number, encoding?: string): number;
  subarray(start?: number, end?: number): Buffer;
  slice(start?: number, end?: number): Buffer;
  copy(target: Uint8Array, targetStart?: number, sourceStart?: number, sourceEnd?: number): number;
  indexOf(value: string | number | Uint8Array, byteOffset?: number, encoding?: string): number;
  lastIndexOf(value: string | number | Uint8Array, byteOffset?: number, encoding?: string): number;
  includes(value: string | number | Uint8Array, byteOffset?: number, encoding?: string): boolean;
  [key: string]: any;
}
declare var Buffer: {
  prototype: Buffer;
  new (arg: any, encodingOrOffset?: any, length?: any): Buffer;
  from(value: any, encodingOrOffset?: any, length?: any): Buffer;
  alloc(size: number, fill?: any, encoding?: string): Buffer;
  allocUnsafe(size: number): Buffer;
  concat(list: readonly Uint8Array[], totalLength?: number): Buffer;
  isBuffer(obj: any): obj is Buffer;
  isEncoding(encoding: any): boolean;
  byteLength(string: string | Uint8Array | ArrayBuffer, encoding?: string): number;
  compare(buf1: Uint8Array, buf2: Uint8Array): number;
};

type NodePlatform = 'aix' | 'android' | 'darwin' | 'freebsd' | 'haiku' | 'linux' | 'openbsd' | 'sunos' | 'win32' | 'cygwin' | 'netbsd' | (string & {});

interface NodeProcessEnv {
  [key: string]: string | undefined;
}

interface NodeProcess {
  argv: string[];
  argv0: string;
  execPath: string;
  execArgv: string[];
  env: NodeProcessEnv;
  platform: NodePlatform;
  arch: string;
  version: string;
  versions: Record<string, string>;
  pid: number;
  ppid: number;
  exitCode?: number;
  stdin: any;
  stdout: any;
  stderr: any;
  cwd(): string;
  chdir(directory: string): void;
  exit(code?: number): never;
  kill(pid: number, signal?: string | number): true;
  hrtime: {
    (time?: [number, number]): [number, number];
    bigint(): bigint;
  };
  nextTick(callback: (...args: any[]) => void, ...args: any[]): void;
  on(event: string, listener: (...args: any[]) => void): NodeProcess;
  once(event: string, listener: (...args: any[]) => void): NodeProcess;
  off(event: string, listener: (...args: any[]) => void): NodeProcess;
  emit(event: string, ...args: any[]): boolean;
  [key: string]: any;
}

declare function fetch(input: any, init?: any): Promise<Response>;
declare function structuredClone<T = any>(value: T, options?: any): T;
declare function queueMicrotask(callback: () => void): void;
declare function atob(data: string): string;
declare function btoa(data: string): string;
declare function setTimeout(callback: (...args: any[]) => void, ms?: number, ...args: any[]): any;
declare function clearTimeout(timeoutId?: any): void;
declare function setInterval(callback: (...args: any[]) => void, ms?: number, ...args: any[]): any;
declare function clearInterval(intervalId?: any): void;
declare function setImmediate(callback: (...args: any[]) => void, ...args: any[]): any;
declare function clearImmediate(immediateId?: any): void;

declare var process: NodeProcess;
declare var console: {
  log(...data: any[]): void;
  error(...data: any[]): void;
  warn(...data: any[]): void;
  info(...data: any[]): void;
  debug(...data: any[]): void;
  trace(...data: any[]): void;
  [key: string]: any;
};
declare var performance: {
  now(): number;
  readonly timeOrigin: number;
  [key: string]: any;
};
declare var crypto: {
  randomUUID(): string;
  getRandomValues<T extends ArrayBufferView | null>(array: T): T;
  readonly subtle: any;
  [key: string]: any;
};

// Flexible browser-stand-in globals used by Node-only site/worker unit tests
declare var window: any;
declare var document: any;
declare var navigator: any;
declare var localStorage: any;
declare var location: any;
declare var self: any;
declare var Worker: any;
declare var guardsCopy: any;
declare function foldPath(text: string): string;

declare module 'node:assert' {
  const assert: any;
  export default assert;
  export const ok: any, equal: any, notEqual: any, strictEqual: any, notStrictEqual: any;
  export const deepEqual: any, notDeepEqual: any, deepStrictEqual: any, notDeepStrictEqual: any;
  export const throws: any, doesNotThrow: any, rejects: any, doesNotReject: any;
  export const match: any, doesNotMatch: any, fail: any, ifError: any, strict: any;
}

declare module 'node:assert/strict' {
  const assert: any;
  export default assert;
  export const ok: any, equal: any, notEqual: any, strictEqual: any, notStrictEqual: any;
  export const deepEqual: any, notDeepEqual: any, deepStrictEqual: any, notDeepStrictEqual: any;
  export const throws: any, doesNotThrow: any, rejects: any, doesNotReject: any;
  export const match: any, doesNotMatch: any, fail: any, ifError: any;
}

declare module 'node:child_process' {
  const cp: any;
  export default cp;
  export const spawn: any, spawnSync: any, exec: any, execSync: any, execFile: any, execFileSync: any, fork: any, ChildProcess: any;
}

declare module 'node:crypto' {
  const cryptoMod: any;
  export default cryptoMod;
  export const createHash: any, createHmac: any, randomBytes: any, randomUUID: any, timingSafeEqual: any, subtle: any, webcrypto: any;
}

declare module 'node:fs' {
  const fs: any;
  export default fs;
  export const promises: any, constants: any;
  export const readFileSync: any, writeFileSync: any, appendFileSync: any, existsSync: any;
  export const statSync: any, lstatSync: any, realpathSync: any, mkdirSync: any, mkdtempSync: any;
  export const readdirSync: any, rmSync: any, rmdirSync: any, unlinkSync: any;
  export const copyFileSync: any, cpSync: any, renameSync: any, symlinkSync: any, readlinkSync: any;
  export const chmodSync: any, accessSync: any, openSync: any, closeSync: any, readSync: any, writeSync: any, fstatSync: any;
  export const createReadStream: any, createWriteStream: any, watch: any, watchFile: any;
}

declare module 'node:fs/promises' {
  const fsp: any;
  export default fsp;
  export const readFile: any, writeFile: any, appendFile: any, stat: any, lstat: any, realpath: any;
  export const mkdir: any, mkdtemp: any, readdir: any, rm: any, unlink: any, copyFile: any, cp: any, rename: any, symlink: any, readlink: any, chmod: any, access: any;
}

declare module 'node:http' {
  const http: any;
  export default http;
  export const createServer: any, request: any, get: any, Server: any, Agent: any;
}

declare module 'node:https' {
  const https: any;
  export default https;
  export const createServer: any, request: any, get: any, Server: any, Agent: any;
}

declare module 'node:module' {
  const mod: any;
  export default mod;
  export function stripTypeScriptTypes(code: string, options?: { mode?: 'strip' | 'transform'; sourceMap?: boolean; sourceUrl?: string }): string;
  export const createRequire: any, builtinModules: any, isBuiltin: any, register: any;
}

declare module 'node:net' {
  const net: any;
  export default net;
  export const createServer: any, createConnection: any, connect: any, Socket: any, Server: any;
}

declare module 'node:os' {
  const os: any;
  export default os;
  export const tmpdir: any, homedir: any, platform: any, arch: any, cpus: any, availableParallelism: any;
  export const EOL: string, devNull: string, hostname: any, userInfo: any, type: any, release: any, networkInterfaces: any;
}

declare module 'node:path' {
  const path: any;
  export default path;
  export const join: any, resolve: any, dirname: any, basename: any, extname: any, relative: any, normalize: any, isAbsolute: any, parse: any, format: any;
  export const sep: string, delimiter: string, posix: any, win32: any;
}

declare module 'node:path/posix' {
  const posix: any;
  export default posix;
  export const join: any, resolve: any, dirname: any, basename: any, extname: any, relative: any, normalize: any, isAbsolute: any, parse: any, format: any, sep: string, delimiter: string;
}

declare module 'node:path/win32' {
  const win32: any;
  export default win32;
  export const join: any, resolve: any, dirname: any, basename: any, extname: any, relative: any, normalize: any, isAbsolute: any, parse: any, format: any, sep: string, delimiter: string;
}

declare module 'node:perf_hooks' {
  const perf: any;
  export default perf;
  export const performance: any, PerformanceObserver: any;
}

declare module 'node:readline' {
  const rl: any;
  export default rl;
  export const createInterface: any, Interface: any, clearLine: any, cursorTo: any;
}

declare module 'node:stream' {
  const stream: any;
  export default stream;
  export const Readable: any, Writable: any, Duplex: any, Transform: any, PassThrough: any, pipeline: any, finished: any;
}

declare module 'node:stream/web' {
  const streamWeb: any;
  export default streamWeb;
  export const ReadableStream: any, WritableStream: any, TransformStream: any;
}

declare module 'node:string_decoder' {
  const sd: any;
  export default sd;
  export const StringDecoder: any;
}

declare module 'node:test' {
  const test: any;
  export default test;
  export { test };
  export const describe: any, it: any, before: any, after: any, beforeEach: any, afterEach: any, mock: any, suite: any;
}

declare module 'node:url' {
  const url: any;
  export default url;
  export const fileURLToPath: any, pathToFileURL: any, URL: any, URLSearchParams: any, parse: any, format: any;
}

declare module 'node:util' {
  const util: any;
  export default util;
  export const isDeepStrictEqual: any, promisify: any, inspect: any, format: any, parseArgs: any, TextEncoder: any, TextDecoder: any, types: any;
}

declare module 'node:vm' {
  const vm: any;
  export default vm;
  export const compileFunction: any, runInNewContext: any, runInContext: any, runInThisContext: any, createContext: any, Script: any;
}

declare module 'node:worker_threads' {
  const wt: any;
  export default wt;
  export const Worker: any, isMainThread: boolean, parentPort: any, workerData: any, MessageChannel: any;
}

declare module 'node:zlib' {
  const zlib: any;
  export default zlib;
  export const gzipSync: any, gunzipSync: any, deflateSync: any, inflateSync: any, brotliCompressSync: any, brotliDecompressSync: any;
}
