// browser.mjs - runs a Microsoft.NET.Sdk.WebAssembly application in Node, with a server of its own for the application to ask.
//
// Usage: node browser.mjs WWWROOT      (the wwwroot folder of the application's build)
//
// Such an application is started by its page. This script stands in for the page: it loads the .NET runtime from the folder's _framework/dotnet.js, which knows the
// application's other files, hands the address of its server over as the one argument, runs Main and ends with Main's exit code.
import { createServer } from 'node:http';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const wwwroot = process.argv[2];
if (!wwwroot) {
  console.error('usage: node browser.mjs WWWROOT');
  process.exit(2);
}

// Only this machine is asked: a test that needs the Internet fails for reasons of its own.
const server = createServer((request, response) => response.end('hello'));
await new Promise((ready) => server.listen(0, '127.0.0.1', ready));

const { dotnet } = await import(pathToFileURL(join(resolve(wwwroot), '_framework', 'dotnet.js')).href);
const { runMainAndExit } = await dotnet.withApplicationArguments(`http://127.0.0.1:${server.address().port}/`).create();
await runMainAndExit();
