'use strict';

const subfinder = require('./modules/subfinder');
const httpx = require('./modules/httpx');
const katana = require('./modules/katana');
const dorking = require('./modules/dorking');
const dirsearch = require('./modules/dirsearch');
const grepSensitive = require('./modules/grep_sensitive');
const exportTxt = require('./modules/export_txt');
const { renderStageBanner } = require('./banner');
const { formatDuration } = require('./utils/url');

const STAGES = [
  {
    key: subfinder.name,
    name: 'Subdomain Enumeration',
    description: 'in-scope discovery via subfinder + assetfinder',
    run: subfinder.run,
  },
  {
    key: httpx.name,
    name: 'HTTP Probing',
    description: 'live hosts, status code, redirect, title and tech via httpx',
    run: httpx.run,
  },
  {
    key: katana.name,
    name: 'URL Harvesting',
    description: 'katana + gau + waybackurls with scope filtering and status enrichment',
    run: katana.run,
  },
  {
    key: dorking.name,
    name: 'Dorking',
    description: 'sensitive file, log, secret and config dorks via search engines',
    run: dorking.run,
  },
  {
    key: dirsearch.name,
    name: 'Content Discovery',
    description: 'path brute forcing via dirsearch',
    run: dirsearch.run,
  },
  {
    key: grepSensitive.name,
    name: 'Sensitive Grep',
    description: 'sensitive file, log, backup and config inspection with true/false scoring',
    run: grepSensitive.run,
  },
  {
    key: exportTxt.name,
    name: 'TXT Export',
    description: 'status-aware TXT and curl exports',
    run: exportTxt.run,
  },
];

const STAGE_KEYS = STAGES.map((s) => s.key);

const STAGE_ALIASES = {
  subs: 'subfinder',
  probe: 'httpx',
  crawl: 'katana',
  dork: 'dorking',
  dirs: 'dirsearch',
};

function loadState(ctx) {
  const existing = ctx.ws.readJson('state.json', null);
  if (existing && existing.stages) return existing;
  return {
    version: 2,
    domain: ctx.domain,
    startedAt: new Date().toISOString(),
    options: ctx.publicOptions,
    stages: {},
    summary: {},
  };
}

function computeSummary(state) {
  const pick = (stage, field) =>
    (state.stages[stage] && state.stages[stage].counts && state.stages[stage].counts[field]) || 0;

  const exp = (state.stages.export_txt && state.stages.export_txt.counts) || {};
  const live = pick('httpx', 'live') || exp.probed || 0;
  const crawled = pick('katana', 'crawled') || exp.crawled || 0;
  const probed = pick('httpx', 'probed') || live;

  return {
    subdomains: pick('subfinder', 'subdomains') || exp.subdomains || 0,
    probed,
    live,
    crawled,
    sensitive: pick('grep_sensitive', 'sensitive') || exp.sensitive || 0,
    vulnCandidates: pick('grep_sensitive', 'vulnCandidates') || exp.vulnCandidates || 0,
    dirs: pick('dirsearch', 'dirs'),
    dorkUrls: pick('dorking', 'urls') || exp.dorkUrls || 0,
    urls: Math.max(pick('katana', 'allUrls'), live, crawled, pick('dorking', 'urls') || exp.dorkUrls || 0),
    exports: exp.exports || 0,
  };
}

function resolveStages(options, config) {
  let requested = options.stages;
  if (!requested || requested.length === 0) {
    requested = config.defaults.stages;
  }
  requested = requested.map((key) => STAGE_ALIASES[key] || key);
  if (requested.includes('all')) return STAGE_KEYS.slice();

  const unknown = requested.filter((k) => !STAGE_KEYS.includes(k));
  if (unknown.length) {
    throw new Error(
      `Unknown stage(s): ${unknown.join(', ')}. Valid: ${STAGE_KEYS.join(', ')}`
    );
  }
  return STAGE_KEYS.filter((k) => requested.includes(k));
}

async function runPipeline(ctx) {
  const selected = resolveStages(ctx.options, ctx.config);
  const active = STAGES.filter((s) => selected.includes(s.key));

  if (active.length === 0) {
    throw new Error('No stages selected');
  }

  const state = loadState(ctx);
  state.domain = ctx.domain;
  state.options = ctx.publicOptions;
  state.startedAt = state.startedAt || new Date().toISOString();
  ctx.data = ctx.data || {};
  ctx.partialState = state;

  const writeSummary = () => {
    ctx.ws.writeJson('summary.json', {
      meta: {
        tool: 'ReconnFox333',
        domain: ctx.domain,
        workspace: ctx.ws.dir,
        startedAt: state.startedAt || null,
        finishedAt: state.finishedAt || null,
      },
      stats: state.summary,
      stages: state.stages,
    });
  };

  const saveState = () => {
    state.summary = computeSummary(state);
    ctx.ws.writeJson('state.json', state);
    writeSummary();
  };

  ctx.state = state;
  ctx.saveState = saveState;

  for (let i = 0; i < active.length; i += 1) {
    const stage = active[i];
    const prior = state.stages[stage.key];

    if (prior && prior.status === 'completed' && !ctx.options.force) {
      ctx.logger.setStage(stage.key);
      ctx.logger.info(`Already completed (${prior.detail || 'ok'}) - skipping (use --force to rerun)`);
      continue;
    }

    ctx.logger.setStage(stage.key);
    ctx.logger.module(stage.key);
    ctx.logger.banner(
      renderStageBanner(i + 1, active.length, stage.name, stage.description)
    );

    const started = Date.now();
    const startedAt = new Date().toISOString();

    try {
      const result = (await stage.run(ctx)) || {};
      const durationMs = Date.now() - started;
      const status = result.skipped ? 'skipped' : 'completed';

      state.stages[stage.key] = {
        key: stage.key,
        name: stage.name,
        status,
        detail: result.detail || '',
        counts: result.counts || {},
        startedAt,
        finishedAt: new Date().toISOString(),
        durationMs,
      };

      if (result.skipped) {
        ctx.logger.warn(`${stage.name}: ${result.detail || 'skipped'}`);
      } else {
        ctx.logger.ok(`${stage.name} finished in ${formatDuration(durationMs)}`);
      }
    } catch (err) {
      const durationMs = Date.now() - started;
      state.stages[stage.key] = {
        key: stage.key,
        name: stage.name,
        status: 'failed',
        error: err && err.message ? err.message : String(err),
        startedAt,
        finishedAt: new Date().toISOString(),
        durationMs,
      };
      ctx.logger.error(`${stage.name} failed: ${state.stages[stage.key].error}`);
    }

    saveState();
  }

  state.finishedAt = new Date().toISOString();
  state.summary = computeSummary(state);
  ctx.ws.writeJson('state.json', state);
  writeSummary();
  ctx.state = state;

  return state;
}

module.exports = {
  STAGES,
  STAGE_KEYS,
  STAGE_ALIASES,
  runPipeline,
  computeSummary,
  resolveStages,
};
