
import { z } from 'zod';

import { SpaceError } from './errors.js';
import { requireSpaceId } from './labels.js';

export const SPACE_USER = '1000:1000';
export const SPACE_HOME = '/home/space';

export const spaceWorkPath = (spaceId: string) => `/spaces/${requireSpaceId(spaceId)}`;

const PROJECT_FOLDER_UNSAFE = /[^A-Za-z0-9._-]+/g;
const PROJECT_FOLDER_MAX_LENGTH = 64;
const PROJECT_FOLDER_FALLBACK = 'project';

export function projectFolderName(projectDirectory: string | null | undefined) {
  const base = String(projectDirectory ?? '').split(/[\\/]+/).filter(Boolean).pop() ?? '';
  const name = base.replace(PROJECT_FOLDER_UNSAFE, '-').replace(/^[.-]+/, '').slice(0, PROJECT_FOLDER_MAX_LENGTH);
  if (!/[A-Za-z0-9]/.test(name) || name.toLowerCase() === 'node_modules') {
    return PROJECT_FOLDER_FALLBACK;
  }
  return name;
}

export const spaceProjectPath = (spaceId: string, projectDirectory: string) => `${spaceWorkPath(spaceId)}/${projectFolderName(projectDirectory)}`;

export const listedSpaceDirectory = (spaceId: string, projectDirectory: string | null, record: { spacePath: string | null; projectPath: string | null } | null | undefined) => (
  projectDirectory === null ? null : record?.projectPath ?? record?.spacePath ?? spaceProjectPath(spaceId, projectDirectory)
);

export function requireSpaceProjectPath(spaceId: string, value: string | null | undefined) {
  const text = String(value ?? '');
  const prefix = `${spaceWorkPath(spaceId)}/`;
  const name = text.slice(prefix.length);
  if (!text.startsWith(prefix) || name === '' || projectFolderName(name) !== name) {
    throw new SpaceError('invalid_space_path', `A project path in space ${spaceId} is ${prefix}<folder>, the spacePath that code in returned`);
  }
  return text;
}

export const spaceHistoryPath = (spaceId: string) => `${spaceWorkPath(spaceId)}/.openchamber-history.git`;

export const TOOLS_MOUNT_PATH = '/opt/openchamber-tools';
export const TOOLS_BIN_PATH = `${TOOLS_MOUNT_PATH}/node_modules/.bin`;
export const TOOLS_PLUGIN_PATH = `${TOOLS_MOUNT_PATH}/node_modules/@opencode/plugin`;
export const TOOLS_MARKER_PATH = `${TOOLS_MOUNT_PATH}/.filled`;

export const SPACE_SERVER_HOST = '127.0.0.1';
export const SPACE_SERVER_PORT = 27600;

export const SPACE_TOKEN_DIRECTORY = `${SPACE_HOME}/.openchamber-space`;
export const SPACE_TOKEN_PATH = `${SPACE_TOKEN_DIRECTORY}/token`;
export const SPACE_IDLE_STOP_PATH = `${SPACE_TOKEN_DIRECTORY}/idle-stop.json`;
export const SPACE_IDLE_EXIT_CODE = 75;
export const SPACE_PERMISSION_DEFAULT_PATH = `${SPACE_TOKEN_DIRECTORY}/permission-default.json`;
const SPACE_AGENT_TASK_TITLE_PATH = `${SPACE_TOKEN_DIRECTORY}/task-title.json`;
export const SPACE_USER_TASK_TITLE_PATH = `${SPACE_TOKEN_DIRECTORY}/user-task-title.json`;

export const GATEKEEPER_ALIAS = 'gatekeeper';
export const GATEKEEPER_CORRIDOR_PORT = 3128;
export const GATEKEEPER_WINDOW_PORT = 8080;
export const GATEKEEPER_CONTROL_HOST = '127.0.0.1';
export const GATEKEEPER_CONTROL_PORT = 9099;

const GATEKEEPER_CORRIDOR_URL = `http://${GATEKEEPER_ALIAS}:${GATEKEEPER_CORRIDOR_PORT}`;
export const spaceWindowUrl = (grantId: string) => `http://${GATEKEEPER_ALIAS}:${GATEKEEPER_WINDOW_PORT}/model/${grantId}`;
// The corridor reads the method of every request, which means it ends the space's TLS. The space
// trusts the certificate the gatekeeper signs with, and fetches it from the window before its own
// server starts. The file lives in the tmpfs: every start writes it again, and a start with no
// way out fails closed, because nothing else in the image trusts that authority.
const SPACE_CA_PATH = '/tmp/openchamber-ca.pem';
const GATEKEEPER_CA_URL = `http://${GATEKEEPER_ALIAS}:${GATEKEEPER_WINDOW_PORT}/ca`;

export const GATEKEEPER_PROGRAM_DIRECTORY = '/tmp/openchamber-gatekeeper';
export const GATEKEEPER_PROGRAM_PATH = `${GATEKEEPER_PROGRAM_DIRECTORY}/gatekeeper.cjs`;
export const GATEKEEPER_BIND_PATH = `${GATEKEEPER_PROGRAM_DIRECTORY}/bind`;

export const spaceOpenCodeConfigDirectory = (spaceId: string) => `${spaceWorkPath(spaceId)}/.opencode`;
export const spaceOpenCodeConfigPath = (spaceId: string) => `${spaceOpenCodeConfigDirectory(spaceId)}/opencode.json`;
export const LEGACY_SPACE_OPENCODE_CONFIG_PATH = `${SPACE_HOME}/.config/opencode/opencode.json`;

// A shared environment source and its optional memory. The host materialises approved files
// under the work volume; the two variables only tell the server inside where its memory lives.
// They are set at creation and never hold a credential.
export const spaceSharedMemoryRoot = (spaceId: string) => `${spaceWorkPath(spaceId)}/.shared/memory`;
export const SPACE_SHARED_MEMORY_DIRECTORY_VARIABLE = 'OPENCHAMBER_SPACE_SHARED_MEMORY_DIR';
export const SPACE_SHARED_MEMORY_MODE_VARIABLE = 'OPENCHAMBER_SPACE_SHARED_MEMORY_MODE';

// A folder on the Docker host the user chose as a read-only environment source. It is mounted at a
// fixed place outside the volumes; the label on the container names the host path the checker
// expects there, and nothing else may be bound into a space.
export const ENVIRONMENT_MOUNT_PATH = '/openchamber-environment';
export const LABEL_ENVIRONMENT_MOUNT = 'openchamber.space.environment-mount';
/** A path `--mount` can carry whole: absolute, normalized, no comma, quote, equals sign, backslash or control character. */
const environmentMountPathSchema = z.string()
  .min(2)
  .max(4096)
  .startsWith('/')
  // oxlint-disable-next-line no-control-regex -- a mount path never holds a control character
  .refine((value) => !/[,"'=\\\x00-\x1f\x7f]/.test(value) && !value.split('/').slice(1).some((part) => part === '' || part === '.' || part === '..'));
export const isEnvironmentMountPath = (value: string) => environmentMountPathSchema.safeParse(value).success;

const IMAGE_PATH = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin';

export const IMAGE_SH = '/bin/sh';
export const IMAGE_CAT = '/bin/cat';
export const IMAGE_CHOWN = '/bin/chown';
export const IMAGE_CURL = '/usr/bin/curl';
export const IMAGE_NODE = '/usr/local/bin/node';
export const IMAGE_BASH = '/bin/bash';
const IMAGE_SLEEP = '/bin/sleep';
export const IMAGE_GIT = '/usr/bin/git';
export const IMAGE_TIMEOUT = '/usr/bin/timeout';

export const IMAGE_ONLY_PATH = `PATH=${IMAGE_PATH};`;

export const SPACE_ENVIRONMENT = Object.freeze({
  HOME: SPACE_HOME,
  PATH: `${IMAGE_PATH}:${TOOLS_BIN_PATH}`,
  HTTPS_PROXY: GATEKEEPER_CORRIDOR_URL,
  https_proxy: GATEKEEPER_CORRIDOR_URL,
  HTTP_PROXY: GATEKEEPER_CORRIDOR_URL,
  http_proxy: GATEKEEPER_CORRIDOR_URL,
  NO_PROXY: `${GATEKEEPER_ALIAS},localhost,127.0.0.1`,
  no_proxy: `${GATEKEEPER_ALIAS},localhost,127.0.0.1`,
  NODE_USE_ENV_PROXY: '1',
  OPENCODE_DISABLE_MODELS_FETCH: '1',
  OPENCODE_DISABLE_AUTOUPDATE: '1',
  OPENCHAMBER_RELAY_HOST: 'off',
  OPENCHAMBER_SPACE_IDLE_STOP_FILE: SPACE_IDLE_STOP_PATH,
  OPENCHAMBER_SPACE_PERMISSION_DEFAULT_FILE: SPACE_PERMISSION_DEFAULT_PATH,
  OPENCHAMBER_SPACE_TASK_TITLE_FILE: SPACE_AGENT_TASK_TITLE_PATH,
  OPENCHAMBER_SPACE_USER_TASK_TITLE_FILE: SPACE_USER_TASK_TITLE_PATH,
  // The corridor ends TLS, so every program in the space that speaks TLS must trust the
  // gatekeeper's own authority. Each variable is the spelling its program reads. A program that
  // reads none of them does not get out, which is the safe direction.
  NODE_EXTRA_CA_CERTS: SPACE_CA_PATH,
  SSL_CERT_FILE: SPACE_CA_PATH,
  CURL_CA_BUNDLE: SPACE_CA_PATH,
  GIT_SSL_CAINFO: SPACE_CA_PATH,
  REQUESTS_CA_BUNDLE: SPACE_CA_PATH,
  PIP_CERT: SPACE_CA_PATH,
  npm_config_cafile: SPACE_CA_PATH,
  // Deno's own spelling. It is here because a plain `deno run` reads none of the others.
  DENO_CERT: SPACE_CA_PATH,
  // Where the command below fetches that certificate, from the gatekeeper's window.
  OPENCHAMBER_SPACE_CA_URL: GATEKEEPER_CA_URL,
});

// The certificate the corridor signs with is fetched first: the gatekeeper runs before the space,
// and both `NODE_EXTRA_CA_CERTS` and the programs that read the other spellings read it at start.
// A failed fetch leaves the space with no way out, which is the safe direction.
const SERVER_SCRIPT = [
  `i=0; while [ "$i" -lt 5 ] && [ ! -s ${SPACE_CA_PATH} ]; do ${IMAGE_CURL} --fail --silent --show-error --max-time 5 --noproxy '*' -o ${SPACE_CA_PATH} "${GATEKEEPER_CA_URL}" && break; i=$((i+1)); ${IMAGE_SLEEP} 0.2; done;`,
  `while [ ! -s ${SPACE_TOKEN_PATH} ]; do ${IMAGE_SLEEP} 0.2; done;`,
  `OPENCHAMBER_UI_PASSWORD="$(${IMAGE_CAT} ${SPACE_TOKEN_PATH})";`,
  'export OPENCHAMBER_UI_PASSWORD;',
  `exec openchamber serve --foreground --api-only --host ${SPACE_SERVER_HOST} --port ${SPACE_SERVER_PORT}`,
].join(' ');

export const SPACE_SERVER_COMMAND = Object.freeze([IMAGE_SH, '-c', SERVER_SCRIPT]);

export const CONNECT_BRIDGE_PROGRAM = [
  'const net = require("node:net");',
  'const [host, port] = process.argv.slice(1);',
  'const socket = net.connect({ host, port: Number(port) });',
  'const leave = (code) => process.stdout.write("", () => process.exit(code));',
  'socket.on("error", (error) => { process.stderr.write(String(error.code || error.message)); leave(1); });',
  'socket.on("connect", () => { process.stdin.pipe(socket); socket.pipe(process.stdout, { end: false }); });',
  'socket.on("close", () => leave(0));',
  'process.stdin.on("error", () => socket.destroy());',
  'process.stdout.on("error", () => socket.destroy());',
].join(' ');

export const SPACE_CONNECT_COMMAND = Object.freeze([IMAGE_NODE, '-e', CONNECT_BRIDGE_PROGRAM, SPACE_SERVER_HOST, String(SPACE_SERVER_PORT)]);

export const GATEKEEPER_ENVIRONMENT = Object.freeze({ HOME: '/tmp' });

const GATEKEEPER_WINDOW_DEADLINE_MS = 300_000;

// No byte in either direction for this long and a tunnel or a request is over. A length like the
// window's deadline, so a test can watch it pass.
const GATEKEEPER_TUNNEL_IDLE_MS = 300_000;

// How long a write the user has not approved waits for the answer in the app before the gatekeeper
// refuses it. Longer than a tool call usually lives would be a wedged agent, not a decision.
const GATEKEEPER_APPROVAL_TIMEOUT_MS = 60_000;

const GATEKEEPER_CORRIDOR_CONNECTIONS = 128;
const GATEKEEPER_WINDOW_CONNECTIONS = 64;
const GATEKEEPER_CONTROL_CONNECTIONS = 8;

const GATEKEEPER_SCRIPT = [
  `while [ ! -s ${GATEKEEPER_PROGRAM_PATH} ]; do ${IMAGE_SLEEP} 0.2; done;`,
  `exec ${IMAGE_NODE} ${GATEKEEPER_PROGRAM_PATH}`,
  GATEKEEPER_BIND_PATH,
  String(GATEKEEPER_CORRIDOR_PORT),
  String(GATEKEEPER_WINDOW_PORT),
  String(GATEKEEPER_CONTROL_PORT),
  String(GATEKEEPER_WINDOW_DEADLINE_MS),
  String(GATEKEEPER_CORRIDOR_CONNECTIONS),
  String(GATEKEEPER_WINDOW_CONNECTIONS),
  String(GATEKEEPER_CONTROL_CONNECTIONS),
  String(GATEKEEPER_TUNNEL_IDLE_MS),
  String(GATEKEEPER_APPROVAL_TIMEOUT_MS),
].join(' ');

export const GATEKEEPER_COMMAND = Object.freeze([IMAGE_SH, '-c', GATEKEEPER_SCRIPT]);
