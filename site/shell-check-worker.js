// The check of guards-md, in a thread of its own: { id, command } comes in, { id, verdict, said } goes out. site/try-command.js
// starts it when somebody tries the first command, and ends it when an answer takes too long.
import { runHookRuntime } from './shell-check.js?v=20261231w';
import { diskOf, judge } from './shell-check-host.js?v=20261231w';
import { project } from './try-command.js?v=20261231w';

const disk = diskOf(project.files, project.closed);

self.onmessage = ({ data: { id, command } }) => {
  const { verdict, said } = judge(runHookRuntime, disk, command);
  self.postMessage({ id, verdict, said });
};
