// own-git.mjs: imported first by the tests that make projects of their own.
// A Git hook and git rebase --exec set these for the repository they run in, and git init or git add would act there.
for (const name of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'GIT_COMMON_DIR', 'GIT_PREFIX', 'GIT_OBJECT_DIRECTORY']) delete process.env[name];
