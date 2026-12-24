const { execFileSync } = require('child_process');

// package.json overrides domutils (GHSA-42h4-gpjh-8xhf) and renderkid's css-select.
// html-webpack-plugin only runs this path when reporting a build error, so a bad
// override passes the build. A child process, because Jest cannot require() ESM.
test('pretty-error renders with the overridden dependencies', () => {
  const script = "process.stdout.write(new (require('pretty-error'))().render(new Error('boom')))";
  expect(execFileSync(process.execPath, ['-e', script], { cwd: __dirname }).toString()).toContain('boom');
});
