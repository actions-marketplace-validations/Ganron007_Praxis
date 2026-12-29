import * as vscode from 'vscode';
import * as path from 'path';
import { runCli } from './cli-runner';
import { escapeHtml, reportSeverity } from './report-utils';

interface Finding {
  file: string;
  line: number;
  severity: 'critical' | 'high' | 'medium' | 'low';
  category: string;
  rule: string;
  title: string;
  description?: string;
  fix?: string;
}

interface ScanReport {
  score: number;
  grade: string;
  totalFindings: number;
  findings: Finding[];
  categories: Record<string, { label: string; findingCount: number }>;
  scanComplete?: boolean;
  scanErrors?: Array<{ agent?: string; message?: string }>;
}

function incompleteSuffix(report: ScanReport): string {
  if (report.scanComplete !== false) return '';
  const errs = (report.scanErrors || []).length;
  return ` (incomplete scan${errs ? `: ${errs} agent error(s)` : ''} — results may be partial)`;
}

const diagnosticCollection = vscode.languages.createDiagnosticCollection('praxis');
const statusBarItem = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 100);

let lastReport: ScanReport | null = null;

const severityMap: Record<string, vscode.DiagnosticSeverity> = {
  critical: vscode.DiagnosticSeverity.Error,
  high: vscode.DiagnosticSeverity.Error,
  medium: vscode.DiagnosticSeverity.Warning,
  low: vscode.DiagnosticSeverity.Information,
};

const severityOrder: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };

export function activate(context: vscode.ExtensionContext) {
  // Status bar
  statusBarItem.command = 'praxis.scanWorkspace';
  statusBarItem.text = '$(shield) Praxis';
  statusBarItem.tooltip = 'Click to scan workspace';
  statusBarItem.show();

  // Commands
  context.subscriptions.push(
    vscode.commands.registerCommand('praxis.scanWorkspace', scanWorkspace),
    vscode.commands.registerCommand('praxis.scanFile', scanCurrentFile),
    vscode.commands.registerCommand('praxis.showReport', showReport),
    diagnosticCollection,
    statusBarItem,
  );

  // Auto-scan on save (debounced per file — save storms must not queue a
  // full workspace scan per keystroke-save)
  const saveTimers = new Map<string, ReturnType<typeof setTimeout>>();
  const scheduleSaveScan = (uri: vscode.Uri) => {
    const key = uri.toString();
    const existing = saveTimers.get(key);
    if (existing) clearTimeout(existing);
    saveTimers.set(key, setTimeout(() => {
      saveTimers.delete(key);
      void scanFile(uri);
    }, 800));
  };
  context.subscriptions.push(
    { dispose: () => { for (const t of saveTimers.values()) clearTimeout(t); saveTimers.clear(); } },
    vscode.workspace.onDidSaveTextDocument((doc) => {
      const config = vscode.workspace.getConfiguration('praxis');
      if (config.get('autoScanOnSave')) {
        scheduleSaveScan(doc.uri);
      }
    })
  );

  // Provide code actions (quick fixes)
  context.subscriptions.push(
    vscode.languages.registerCodeActionsProvider('*', new PraxisCodeActionProvider(), {
      providedCodeActionKinds: [vscode.CodeActionKind.QuickFix],
    })
  );
}

async function scanWorkspace() {
  const folders = vscode.workspace.workspaceFolders;
  if (!folders?.length) {
    vscode.window.showWarningMessage('No workspace folder open');
    return;
  }

  const workspacePath = folders[0].uri.fsPath;
  statusBarItem.text = '$(loading~spin) Scanning...';

  try {
    const config = vscode.workspace.getConfiguration('praxis');
    const flags: string[] = [];
    // Dependency audit is on by default in `scan`; there is no --deps flag to
    // pass, and appending one produced a malformed command line.
    if (config.get<boolean>('deep')) flags.push('--deep');
    if (config.get<boolean>('noAi')) flags.push('--no-ai');

    // `scan`, not `audit`: `praxis audit` is an alias for `agents audit` and
    // returns { findings, summary } with no grade, score, or totalFindings, so
    // the status bar rendered "Praxis: undefined (undefined/100)".
    const { stdout } = await runCli(config.get<string>('cliPath'),
      ['scan', workspacePath, '--json', ...flags], workspacePath, 120_000, 10 * 1024 * 1024);

    const report: ScanReport = JSON.parse(stdout);
    lastReport = report;

    applyDiagnostics(report, workspacePath);
    updateStatusBar(report);

    const msg = `Praxis: ${report.grade} (${report.score}/100) — ${report.totalFindings} findings${incompleteSuffix(report)}`;
    if (report.score >= 80) {
      vscode.window.showInformationMessage(msg);
    } else if (report.score >= 60) {
      vscode.window.showWarningMessage(msg);
    } else {
      vscode.window.showErrorMessage(msg);
    }
  } catch (err) {
    statusBarItem.text = '$(shield) Praxis';
    const msg = err instanceof Error ? err.message : String(err);
    if (msg.includes('not found') || msg.includes('not recognized')) {
      vscode.window.showErrorMessage('Praxis CLI not found. Install with: npm install -g praxis-sec');
    } else {
      vscode.window.showErrorMessage(`Praxis scan failed: ${msg.slice(0, 200)}`);
    }
  }
}

async function scanCurrentFile() {
  const editor = vscode.window.activeTextEditor;
  if (!editor) return;
  await scanFile(editor.document.uri);
}

async function scanFile(uri: vscode.Uri) {
  const filePath = uri.fsPath;
  const workspacePath = vscode.workspace.getWorkspaceFolder(uri)?.uri.fsPath;
  if (!workspacePath) return;

  try {
    const config = vscode.workspace.getConfiguration('praxis');
    const flags = ['--json', '--no-deps', '--no-ai'];
    // Full scans require a directory. Scan the workspace and select this file's
    // findings; passing a file as the root previously returned a false clean scan.
    const { stdout } = await runCli(config.get<string>('cliPath'),
      ['scan', workspacePath, ...flags], workspacePath, 120_000, 5 * 1024 * 1024);

    // Parse findings for this file.
    // `scan --json` writes pretty-printed JSON, so the payload spans many lines.
    // Reading only the first line that starts with `{` yielded the string "{"
    // and JSON.parse always threw, which surfaced as "Praxis scan failed".
    const report: ScanReport = JSON.parse(stdout);
    if (report.scanComplete === false) {
      const errs = (report.scanErrors || []).length;
      vscode.window.showWarningMessage(`Praxis: file scan incomplete${errs ? ` (${errs} agent error(s))` : ''} — diagnostics may be stale.`);
    }
    const minSeverity = config.get<string>('severity') || 'medium';
    const minLevel = severityOrder[minSeverity] ?? 2;
    const isWin = path.sep === '\\';
    const norm = (p: string) => {
      const n = path.normalize(p);
      return isWin ? n.toLowerCase() : n;
    };
    const normTarget = norm(path.resolve(filePath));
    const normRel = norm(path.relative(workspacePath, filePath));

    const fileFindings = report.findings.filter(f => {
      if ((severityOrder[f.severity] ?? 3) > minLevel) return false;
      const absPath = path.resolve(workspacePath, f.file);
      return norm(absPath) === normTarget || norm(f.file) === normRel;
    });

    if (fileFindings.length > 0 && config.get<boolean>('showInlineHints') !== false) {
      const diagnostics = fileFindings.map(f => createDiagnostic(f));
      diagnosticCollection.set(uri, diagnostics);
    } else {
      diagnosticCollection.delete(uri);
    }
    if (statusBarItem.text === '$(warning) Praxis: file scan error') {
      if (lastReport) {
        updateStatusBar(lastReport);
      } else {
        statusBarItem.text = '$(shield) Praxis';
      }
    }
  } catch (err: any) {
    const msg = err instanceof Error ? err.message : String(err);
    statusBarItem.text = '$(warning) Praxis: file scan error';
    vscode.window?.showWarningMessage?.(`Praxis file scan failed: ${msg}`);
  }
}

function applyDiagnostics(report: ScanReport, workspacePath: string) {
  diagnosticCollection.clear();

  const config = vscode.workspace.getConfiguration('praxis');
  if (config.get<boolean>('showInlineHints') === false) return;
  const minSeverity = config.get<string>('severity') || 'medium';
  const minLevel = severityOrder[minSeverity] ?? 2;

  const fileMap = new Map<string, vscode.Diagnostic[]>();

  for (const finding of report.findings) {
    if ((severityOrder[finding.severity] ?? 3) > minLevel) continue;

    const absPath = path.resolve(workspacePath, finding.file);
    const uri = vscode.Uri.file(absPath);
    const key = uri.toString();

    if (!fileMap.has(key)) fileMap.set(key, []);
    fileMap.get(key)!.push(createDiagnostic(finding));
  }

  for (const [uriStr, diagnostics] of fileMap) {
    diagnosticCollection.set(vscode.Uri.parse(uriStr), diagnostics);
  }
}

function createDiagnostic(finding: Finding): vscode.Diagnostic {
  const line = Math.max(0, (finding.line || 1) - 1);
  const range = new vscode.Range(line, 0, line, 999);
  const severity = severityMap[finding.severity] ?? vscode.DiagnosticSeverity.Warning;

  const diagnostic = new vscode.Diagnostic(range, `${finding.title}: ${finding.description || finding.rule}`, severity);
  diagnostic.source = 'Praxis';
  diagnostic.code = finding.rule;

  // Store fix info for code actions
  if (finding.fix) {
    diagnostic.relatedInformation = [
      new vscode.DiagnosticRelatedInformation(
        new vscode.Location(vscode.Uri.parse(''), new vscode.Range(0, 0, 0, 0)),
        `Fix: ${finding.fix}`
      ),
    ];
  }

  return diagnostic;
}

function updateStatusBar(report: ScanReport) {
  const icon = report.score >= 80 ? '$(pass)' : report.score >= 60 ? '$(warning)' : '$(error)';
  statusBarItem.text = `${icon} ${report.grade} ${report.score}/100`;
  statusBarItem.tooltip = `Praxis: ${report.totalFindings} findings\nClick to re-scan`;
  statusBarItem.color = report.score >= 80 ? '#4ade80' : report.score >= 60 ? '#fbbf24' : '#f87171';
}

function showReport() {
  if (!lastReport) {
    vscode.window.showInformationMessage('No scan report available. Run a scan first.');
    return;
  }

  const panel = vscode.window.createWebviewPanel('praxisReport', `Praxis Report — ${lastReport.grade}`, vscode.ViewColumn.One, {});

  const cats = Object.entries(lastReport.categories || {})
    .filter(([, v]) => v.findingCount > 0)
    .map(([, v]) => `<tr><td>${escapeHtml(v.label)}</td><td>${escapeHtml(v.findingCount)}</td></tr>`)
    .join('');

  const findings = lastReport.findings
    .map(f => `<tr><td><span class="sev sev-${reportSeverity(f.severity)}">${escapeHtml(f.severity)}</span></td><td>${escapeHtml(f.title)}</td><td><code>${escapeHtml(f.file)}:${escapeHtml(f.line || '')}</code></td><td>${escapeHtml(f.fix)}</td></tr>`)
    .join('');

  panel.webview.html = `<!DOCTYPE html>
<html><head><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';"><style>
  body { font-family: var(--vscode-font-family); color: var(--vscode-foreground); padding: 20px; }
  h1 { font-size: 20px; } h2 { font-size: 16px; margin-top: 24px; }
  table { width: 100%; border-collapse: collapse; margin-top: 8px; }
  th, td { padding: 8px; text-align: left; border-bottom: 1px solid var(--vscode-panel-border); }
  .sev { padding: 2px 6px; border-radius: 3px; font-size: 11px; font-weight: 700; text-transform: uppercase; }
  .sev-critical { background: #f8717120; color: #f87171; }
  .sev-high { background: #fb923c20; color: #fb923c; }
  .sev-medium { background: #fbbf2420; color: #fbbf24; }
  .sev-low { background: #4ade8020; color: #4ade80; }
  code { font-size: 12px; color: var(--vscode-textLink-foreground); }
  .score { font-size: 36px; font-weight: 800; font-family: monospace; }
</style></head><body>
  <h1>Praxis Security Report</h1>
  <p class="score">${escapeHtml(lastReport.grade)} — ${escapeHtml(lastReport.score)}/100</p>
  <p>${escapeHtml(lastReport.totalFindings)} findings</p>
  ${cats ? `<h2>Categories</h2><table><tr><th>Category</th><th>Findings</th></tr>${cats}</table>` : ''}
  ${findings ? `<h2>Findings</h2><table><tr><th>Severity</th><th>Title</th><th>File</th><th>Fix</th></tr>${findings}</table>` : '<p>No findings — your code looks clean!</p>'}
</body></html>`;
}

class PraxisCodeActionProvider implements vscode.CodeActionProvider {
  provideCodeActions(document: vscode.TextDocument, range: vscode.Range): vscode.CodeAction[] {
    const diagnostics = vscode.languages.getDiagnostics(document.uri);
    const actions: vscode.CodeAction[] = [];

    for (const diagnostic of diagnostics) {
      if (diagnostic.source !== 'Praxis') continue;
      if (!diagnostic.range.intersection(range)) continue;

      const lineNum = diagnostic.range.start.line;
      if (lineNum < 0 || lineNum >= document.lineCount) continue;
      const line = document.lineAt(lineNum);
      if (/praxis-ignore/i.test(line.text)) continue;

      // Suppress action with language-appropriate inline comment syntax (allowlisted)
      const langId = document.languageId;
      const slashLangs = new Set(['javascript', 'javascriptreact', 'typescript', 'typescriptreact', 'java', 'c', 'cpp', 'csharp', 'go', 'rust', 'swift', 'kotlin', 'php', 'scala', 'dart']);
      const hashLangs = new Set(['python', 'yaml', 'toml', 'shellscript', 'ruby', 'dockerfile', 'makefile', 'ini', 'dotenv', 'properties', 'perl', 'r', 'elixir', 'powershell']);
      const dashLangs = new Set(['sql', 'lua', 'haskell']);
      const htmlLangs = new Set(['html', 'xml', 'markdown', 'svg']);

      let comment = '';
      if (slashLangs.has(langId)) comment = ' // praxis-ignore';
      else if (hashLangs.has(langId)) comment = ' # praxis-ignore';
      else if (dashLangs.has(langId)) comment = ' -- praxis-ignore';
      else if (htmlLangs.has(langId)) comment = ' <!-- praxis-ignore -->';

      if (comment) {
        const suppress = new vscode.CodeAction(`Praxis: Ignore ${diagnostic.code}`, vscode.CodeActionKind.QuickFix);
        suppress.diagnostics = [diagnostic];
        suppress.edit = new vscode.WorkspaceEdit();
        suppress.edit.insert(document.uri, line.range.end, comment);
        actions.push(suppress);
      }
    }

    return actions;
  }
}

export function deactivate() {
  diagnosticCollection.dispose();
  statusBarItem.dispose();
}
