import { tool } from '../src/ioc-enrich.js';
const r = tool.run(tool.sample);
console.log(`Max heuristic risk: ${r.score}/100`);
console.log(r.verdict);
for (const f of r.findings) console.log(`[${f.severity}] ${f.title}`);
console.log('\n' + r.output.split('STIX 2.1 bundle:')[0].trim());
const bundle = JSON.parse(r.output.split('STIX 2.1 bundle:\n')[1]);
console.log(`\nSTIX bundle: ${bundle.objects.length} indicator objects, spec ${bundle.objects[0].spec_version}`);
