const fs = require("node:fs");
const html = fs.readFileSync("index.html", "utf8");
const match = html.match(/<script>([\\s\\S]*?)<\\/script>/i);
if (!match) throw new Error("No inline application script found in index.html");
new Function(match[1]);
console.log("MOVIEHUB browser script syntax: OK");
