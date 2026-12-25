'use strict';

const path = require('path');
const fsx = require('./utils/fsx');
const colors = require('./colors');
const { Logger } = require('./logger');
const { loadConfig, DEFAULT_CONFIG, DEFAULT_CONFIG_PATH } = require('./config/config');
const { detectTools, missingTools, TOOL_ORDER } = require('./tools');
const { createWorkspace } = require('./workspace');
const { normalizeHost } = require('./utils/url');
const { renderBanner } = require('./banner');
const { runPipeline, STAGES, resolveStages } = require('./pipeline');
const { generateReport } = require('./report');
const exportTxt = require('./modules/export_txt');
const { version } = require('../package.json');

const STAGE_KEYS = STAGES.map((s) => s.key);

const HELP = `
${colors.orangeBold('ReconnFox333')} ${colors.dim('v' + version)} - modular recon assessment suite

${colors.bold('USAGE')}
  reconfox -d <domain> [options]

${colors.bold('TARGET')}
  -d, --domain <domain>        target domain (required unless --resume)
  -o, --output <dir>           workspace output directory (default: ./output)
  -w, --workspace <name>       custom workspace folder name
      --resume <path>          resume an existing workspace

${colors.bold('STAGES')}
      --stages <list>          comma list: ${STAGE_KEYS.join(', ')}
      --all                    run every stage (default)
      --force                  re-run stages already marked completed

${colors.bold('TUNING')}
      --threads <n>            concurrency for httpx/katana/gau/assetfinder (default 40)
      --timeout <sec>          per-tool timeout in seconds (default 900)
      --http-timeout <sec>     per-request HTTP timeout (default 10)
      --delay <ms>             delay between sensitive requests (default 200)
      --with-curl              append curl test commands to TXT exports
      --katana-depth <n>       katana crawl depth (default 2)
      --dirs-limit <n>         max live hosts to brute force (default 3)
      --dirs-threads <n>       dirsearch threads per host (default 20)
      --dirs-host <url>        in-scope host(s) for dirsearch (comma separated / repeat)
      --url-scope <root|subs>  root = apex/www only, subs = apex + subdomains (default: root)
      --exclude <regex>        regex of subdomains/hosts to exclude
      --max-urls <n>           max URLs in the HTML report and primary URL exports
      --no-report              skip HTML report generation

${colors.bold('OUTPUT')}
      --json                   emit machine-readable summary JSON to stdout
  -q, --quiet                  reduce console output
      --debug                  verbose debug logging

${colors.bold('UTILITIES')}
      --doctor, --list-tools   show toolchain availability and install hints
      --init-config            write ./reconfox.config.json from defaults
  -h, --help                   show this help
  -v, --version                show version

${colors.bold('EXAMPLES')}
  ${colors.dim('$')} reconfox -d example.com --delay 200 --with-curl
  ${colors.dim('$')} reconfox -d example.com --stages subfinder,httpx,katana,dorking,dirsearch,grep_sensitive,export_txt
  ${colors.dim('$')} reconfox -d example.com --url-scope subs --dirs-limit 5
  ${colors.dim('$')} reconfox -d example.com --dirs-host https://app.example.com
  ${colors.dim('$')} reconfox --resume output\\example.com\\20260101-120000

${colors.dim('Only test assets you are authorised to assess.')}
`;

function parseArgs(argv) {
  const opts = {
    stages: [],
    dirsHosts: [],
  };
  const valueFlags = new Set([
    '-d', '--domain', '-o', '--output', '-w', '--workspace', '--resume',
    '--stages', '-s', '--threads', '--timeout', '--http-timeout',
    '--katana-depth', '--dirs-limit', '--dirs-threads', '--dirs-host',
    '--url-scope', '--exclude', '--max-urls', '--delay',
  ]);

  const takeValue = (i, name) => {
    const next = argv[i + 1];
    if (next == null || (valueFlags.has(next) && next !== '-')) {
      throw new Error(`Missing value for ${name}`);
    }
    return next;
  };

  for (let i = 0; i < argv.length; i += 1) {
    let arg = argv[i];
    let inlineValue = null;
    if (arg.startsWith('--') && arg.includes('=')) {
      const idx = arg.indexOf('=');
      inlineValue = arg.slice(idx + 1);
      arg = arg.slice(0, idx);
    }

    const val = () => {
      if (inlineValue != null) return inlineValue;
      const v = takeValue(i, arg);
      i += 1;
      return v;
    };

    switch (arg) {
      case '-d':
      case '--domain':
        opts.domain = val();
        break;
      case '-o':
      case '--output':
        opts.output = val();
        break;
      case '-w':
      case '--workspace':
        opts.workspace = val();
        break;
      case '--resume':
        opts.resume = val();
        break;
      case '-s':
      case '--stages':
        opts.stages.push(...val().split(',').map((s) => s.trim()).filter(Boolean));
        break;
      case '--threads':
        opts.threads = Number(val());
        break;
      case '--timeout':
        opts.timeout = Number(val());
        break;
      case '--http-timeout':
        opts.httpTimeout = Number(val());
        break;
      case '--katana-depth':
        opts.katanaDepth = Number(val());
        break;
      case '--dirs-limit':
        opts.dirsLimit = Number(val());
        break;
      case '--dirs-threads':
        opts.dirsThreads = Number(val());
        break;
      case '--dirs-host':
        opts.dirsHosts.push(...val().split(',').map((s) => s.trim()).filter(Boolean));
        break;
      case '--url-scope':
        opts.urlScope = val();
        break;
      case '--exclude':
        opts.exclude = val();
        break;
      case '--max-urls':
        opts.maxUrls = Number(val());
        break;
      case '--delay':
        opts.delay = Number(val());
        break;
      case '--with-curl':
        opts.withCurl = true;
        break;
      case '--all':
        opts.all = true;
        break;
      case '--force':
        opts.force = true;
        break;
      case '--no-report':
        opts.noReport = true;
        break;
      case '--json':
        opts.json = true;
        break;
      case '-q':
      case '--quiet':
        opts.quiet = true;
        break;
      case '--debug':
        opts.debug = true;
        break;
      case '--doctor':
      case '--list-tools':
        opts.doctor = true;
        break;
      case '--init-config':
        opts.initConfig = true;
        break;
      case '-h':
      case '--help':
        opts.help = true;
        break;
      case '-v':
      case '--version':
        opts.version = true;
        break;
      default:
        if (arg.startsWith('-')) {
          throw new Error(`Unknown option: ${arg}`);
        }
        if (!opts.domain) opts.domain = arg;
        break;
    }
  }

  return opts;
}

function validateNumeric(opts) {
  const numeric = [
    ['threads', 1, 500],
    ['timeout', 10, 86400],
    ['httpTimeout', 1, 300],
    ['katanaDepth', 1, 10],
    ['dirsLimit', 1, 200],
    ['dirsThreads', 1, 500],
    ['maxUrls', 100, 1000000],
    ['delay', 0, 60000],
  ];
  for (const [key, min, max] of numeric) {
    if (opts[key] == null) continue;
    const n = Number(opts[key]);
    if (!Number.isFinite(n) || n < min || n > max) {
      throw new Error(`Invalid --${key.replace(/[A-Z]/g, (m) => '-' + m.toLowerCase())} value: ${opts[key]}`);
    }
    opts[key] = n;
  }
  if (opts.urlScope && !['root', 'subs'].includes(opts.urlScope)) {
    throw new Error(`Invalid --url-scope: ${opts.urlScope} (use root or subs)`);
  }
}

function normalizeTarget(input) {
  if (!input) return null;
  let v = String(input).trim();
  if (/^https?:\/\//i.test(v)) {
    try {
      v = new URL(v).hostname;
    } catch (_) {
      return null;
    }
  } else {
    v = v.split('/')[0];
  }
  return normalizeHost(v);
}

function printDoctor(config, tools) {
  const logger = new Logger();
  logger.banner(renderBanner());
  const rows = TOOL_ORDER.map((name) => {
    const t = tools[name];
    const status = t.available ? colors.green('AVAILABLE') : colors.red('MISSING  ');
    const where = t.available ? colors.dim(t.path || t.cmd.join(' ')) : colors.dim(t.install || '-');
    return `  ${status}  ${name.padEnd(13)} ${where}`;
  });

  logger.raw(colors.bold('ENVIRONMENT'));
  logger.raw(`  node          ${process.version}`);
  logger.raw(`  platform      ${process.platform} ${process.arch}`);
  logger.raw(`  cwd           ${process.cwd()}`);
  logger.raw(`  config        ${config.userConfigPath || colors.dim('(defaults) ' + DEFAULT_CONFIG_PATH)}`);
  logger.raw('');
  logger.raw(colors.bold('TOOLCHAIN'));
  logger.raw(rows.join('\n'));

  const missing = missingTools(tools);
  logger.raw('');
  if (missing.length === 0) {
    logger.ok('All tools available. You are ready to hunt.');
  } else {
    logger.warn(`${missing.length} tool(s) missing. Install with:`);
    for (const name of missing) {
      const install = tools[name] && tools[name].install;
      if (install) logger.raw(`  ${colors.orange('$')} ${install}`);
    }
    logger.raw('');
    logger.raw(colors.dim('Go tools require Go: https://go.dev/dl/ then add %USERPROFILE%\\go\\bin to PATH.'));
    logger.raw(colors.dim('dirsearch is Python: pip install dirsearch (or set tools.dirsearch.cmd to ["python","-m","dirsearch"]).'));
    logger.raw(colors.dim('Or run:  powershell -ExecutionPolicy Bypass -File .\\install.ps1'));
  }
  logger.raw('');
  return missing;
}

function writeInitConfig(cwd) {
  const target = path.join(cwd, 'reconfox.config.json');
  if (fsx.exists(target)) {
    return { path: target, created: false };
  }
  fsx.writeText(target, JSON.stringify(DEFAULT_CONFIG, null, 2) + '\n');
  return { path: target, created: true };
}

function buildPublicOptions(opts, config) {
  const d = config.defaults;
  const stages = opts.all || !opts.stages.length ? d.stages.slice() : opts.stages.slice();
  return {
    stages,
    threads: opts.threads != null ? opts.threads : d.threads,
    timeout: opts.timeout != null ? opts.timeout : d.timeout,
    httpTimeout: opts.httpTimeout != null ? opts.httpTimeout : d.httpTimeout,
    delay: opts.delay != null ? opts.delay : d.delay,
    withCurl: Boolean(opts.withCurl || d.withCurl),
    katanaDepth: opts.katanaDepth != null ? opts.katanaDepth : d.katanaDepth,
    dirsLimit: opts.dirsLimit != null ? opts.dirsLimit : d.dirsLimit,
    dirsThreads: opts.dirsThreads != null ? opts.dirsThreads : d.dirsThreads,
    dirsTimeout: d.dirsTimeout,
    dirsHosts: opts.dirsHosts.slice(),
    urlScope: opts.urlScope || d.urlScope,
    reportMaxUrls: opts.maxUrls != null ? opts.maxUrls : d.reportMaxUrls,
    exclude: opts.exclude || '',
    force: Boolean(opts.force),
  };
}

function printRunHeader(ctx, selectedStages) {
  const logger = ctx.logger;
  logger.raw(colors.bold('TARGET') + '       ' + colors.orangeBold(ctx.domain));
  logger.raw(colors.bold('WORKSPACE') + '    ' + colors.dim(ctx.ws.dir));
  logger.raw(colors.bold('STAGES') + '       ' + colors.dim(selectedStages.join(' | ')));
  const missing = missingTools(ctx.tools);
  if (missing.length) {
    logger.raw(colors.bold('MISSING') + '      ' + colors.yellow(missing.join(', ')));
  }
  logger.raw('');
}

function printSummary(ctx, state, reportPath) {
  const logger = ctx.logger;
  const s = state.summary || {};
  logger.raw('');
  logger.raw(colors.orangeBold('  ASSESSMENT SUMMARY'));
  logger.raw(colors.dimOrange('  ' + '-'.repeat(46)));
  logger.summary({
    Subdomains: s.subdomains || 0,
    'Probed URLs': s.probed || 0,
    'Crawled URLs': s.crawled || 0,
    Sensitive: s.sensitive || 0,
    Candidates: s.vulnCandidates || 0,
    'Paths found': s.dirs || 0,
    Exports: s.exports || 0,
  });
  logger.raw('');
  if (reportPath) {
    logger.raw('  ' + colors.green('HTML report') + '  ' + colors.underline(reportPath));
  }
  logger.raw('  ' + colors.dim('Workspace') + '    ' + ctx.ws.dir);
  logger.raw('');
}

async function runScan(opts, loaded) {
  const config = loaded.config;
  const logger = new Logger({
    quiet: opts.quiet,
    json: opts.json,
    debug: opts.debug,
  });

  let domain = normalizeTarget(opts.domain);
  if (opts.domain && !domain) {
    throw new Error(`Invalid target domain: ${opts.domain}`);
  }
  const resumePath = opts.resume ? path.resolve(opts.resume) : null;

  if (resumePath) {
    const meta = fsx.readJson(path.join(resumePath, 'meta.json'), null);
    if (!domain && meta && meta.domain) domain = meta.domain;
    if (!domain) {
      throw new Error('--resume requires a workspace with meta.json containing a domain');
    }
  }

  if (!domain) {
    throw new Error('No target domain provided. Use -d <domain> or --resume <workspace>.');
  }

  const tools = detectTools(config);
  const publicOptions = buildPublicOptions(opts, config);

  const ws = createWorkspace({
    domain,
    baseDir: opts.output || config.outputDir || 'output',
    name: opts.workspace,
    resumePath,
  });

  const excludeRegex = opts.exclude
    ? (() => {
        try {
          return new RegExp(opts.exclude, 'i');
        } catch (e) {
          throw new Error(`Invalid --exclude regex: ${e.message}`);
        }
      })()
    : null;

  const ctx = {
    domain,
    ws,
    config,
    tools,
    logger,
    options: publicOptions,
    publicOptions,
    exclude: excludeRegex,
    originalArgv: process.argv.slice(2),
  };

  const meta = {
    tool: 'ReconnFox333',
    version,
    domain,
    workspace: ws.dir,
    createdAt: new Date().toISOString(),
    argv: process.argv.slice(2),
    options: publicOptions,
    tools: Object.fromEntries(
      TOOL_ORDER.map((n) => [n, { available: tools[n].available, cmd: tools[n].cmd }])
    ),
  };
  ws.writeJson('meta.json', meta);

  if (!opts.quiet && !opts.json) {
    logger.banner(renderBanner());
  }

  const selected = resolveStages({ stages: publicOptions.stages }, config);
  const selectedNames = STAGES.filter((s) => selected.includes(s.key)).map((s) => s.name);
  printRunHeader(ctx, selectedNames);

  ctx.exportTimestamp = fsx.timestamp();
  let interrupted = false;
  const onSigint = async () => {
    if (interrupted) process.exit(1);
    interrupted = true;
    logger.clearLive();
    logger.setStage(null);
    process.stdout.write('\n[!] Stopping... Saving partial data\n');
    try {
      await exportTxt.run(ctx);
    } catch (err) {
      process.stderr.write(`[!] Partial export failed: ${err.message}\n`);
    }
    process.exit(0);
  };
  process.once('SIGINT', onSigint);

  let state;
  let reportPath = null;
  try {
    state = await runPipeline(ctx);
    if (!opts.noReport) {
      logger.setStage(null);
      try {
        const result = generateReport(ctx, state);
        reportPath = result.reportPath;
      } catch (err) {
        logger.error(`Report generation failed: ${err.message}`);
      }
    }
  } finally {
    process.removeListener('SIGINT', onSigint);
  }

  printSummary(ctx, state, reportPath);

  const failed = Object.values(state.stages).filter((s) => s.status === 'failed');
  const result = {
    target: domain,
    workspace: ws.dir,
    report: reportPath,
    stats: state.summary,
    stages: state.stages,
    tools: Object.fromEntries(TOOL_ORDER.map((n) => [n, tools[n].available])),
    failedStages: failed.map((s) => s.key),
  };

  if (opts.json) {
    process.stdout.write(JSON.stringify(result, null, 2) + '\n');
  }

  return failed.length ? 2 : 0;
}

async function main(rawArgv) {
  const argv = rawArgv || process.argv.slice(2);
  const loaded = loadConfig(process.cwd());

  let opts;
  try {
    opts = parseArgs(argv);
    validateNumeric(opts);
  } catch (err) {
    process.stderr.write(colors.red('error: ') + err.message + '\n\n');
    process.stderr.write('Run reconfox --help for usage.\n');
    return 1;
  }

  if (opts.help || (argv.length === 0 && !opts.doctor && !opts.initConfig)) {
    process.stdout.write(HELP + '\n');
    return 0;
  }

  if (opts.version) {
    process.stdout.write(`ReconnFox333 v${version}\n`);
    return 0;
  }

  if (opts.initConfig) {
    const result = writeInitConfig(process.cwd());
    const logger = new Logger();
    if (result.created) {
      logger.ok(`Wrote config: ${result.path}`);
    } else {
      logger.warn(`Config already exists: ${result.path}`);
    }
    return 0;
  }

  if (opts.doctor) {
    const tools = detectTools(loaded.config);
    const missing = printDoctor(loaded.config, tools);
    return missing.length ? 0 : 0;
  }

  try {
    return await runScan(opts, loaded);
  } catch (err) {
    process.stderr.write(colors.red('error: ') + err.message + '\n');
    if (opts.debug && err.stack) process.stderr.write(err.stack + '\n');
    return 1;
  }
}

module.exports = { main, parseArgs, normalizeTarget };




