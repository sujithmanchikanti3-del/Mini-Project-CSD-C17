import * as vscode from 'vscode';
import { analyzeProject } from '../analyzeProject';
import { sanitizeErrorMessage, stripControlCharacters } from '../common/sanitize';
import { WorkspaceScanError } from '../scanner/types';
import { NvdClient, redactSecrets } from '../vulnerability/nvdClient';
import { NvdCache } from '../vulnerability/nvdCache';
import { ApiKeyStore, CONSENT_MESSAGE, NetworkConsent } from '../vulnerability/nvdCredentials';
import { hasQueryableDependencies } from '../vulnerability/vulnerabilityAssessment';
import { assembleUnifiedAssessment, runVulnerabilityStage, VulnerabilityStage } from './unifiedAssessment';
import { formatUnifiedReport, formatUnifiedSummary } from './formatUnifiedReport';

/**
 * "Run Unified Assessment": the offline local analysis ALWAYS runs; the NVD stage runs only after consent, and any
 * problem with it (declined, offline, failed, cancelled) leaves the local result intact and labelled.
 * Registered by src/main.ts; the V0.6 "Analyze Project" command is untouched.
 */
export const UNIFIED_COMMAND_ID = 'securityArchitectureAssessment.runUnifiedAssessment';

export function registerUnifiedCommand(context: vscode.ExtensionContext): void {
  const channel = vscode.window.createOutputChannel('Security Architecture: Unified Assessment');
  context.subscriptions.push(channel);
  const keys = new ApiKeyStore(context.secrets);
  const consent = new NetworkConsent(context.globalState, async () => {
    const choice = await vscode.window.showInformationMessage(CONSENT_MESSAGE, { modal: true }, 'Allow');
    return choice === 'Allow';
  });

  context.subscriptions.push(
    vscode.commands.registerCommand(UNIFIED_COMMAND_ID, async () => {
      try {
        await run(channel, keys, consent, context);
      } catch (error) {
        const message = redactSecrets(sanitizeErrorMessage(error));
        channel.appendLine(`[${new Date().toISOString()}] ERROR in runUnifiedAssessment: ${message}`);
        vscode.window.showErrorMessage(`Security Architecture: ${message}`);
      }
    })
  );
}

async function run(channel: vscode.OutputChannel, keys: ApiKeyStore, consent: NetworkConsent, context: vscode.ExtensionContext): Promise<void> {
  const folders = vscode.workspace.workspaceFolders;
  if (!folders || folders.length === 0) {
    vscode.window.showWarningMessage('Please open a workspace before running the security assessment.');
    return;
  }
  const folder = folders[0];
  if (folder.uri.scheme !== 'file') {
    vscode.window.showErrorMessage('Security Architecture: only local workspace folders can be assessed (remote/virtual workspaces are not supported yet).');
    return;
  }

  let local;
  try {
    local = await analyzeProject(folder.uri.fsPath, folder.name); // offline
  } catch (error) {
    if (error instanceof WorkspaceScanError) {
      vscode.window.showErrorMessage(`Security Architecture: ${sanitizeErrorMessage(error)}`);
      return;
    }
    throw error;
  }

  let stage: VulnerabilityStage;
  let apiKey: string | null = null;
  if (!hasQueryableDependencies(local.technology)) {
    stage = await runVulnerabilityStage(local.technology, local.scan.workspaceName, null, 'No dependency has a supported ecosystem and a curated CPE mapping, so NVD was not contacted.');
  } else if (!(await consent.ensure())) {
    stage = await runVulnerabilityStage(local.technology, local.scan.workspaceName, null, 'Network access to NVD was not allowed, so no request was made.');
  } else {
    apiKey = await keys.get();
    const abort = new AbortController();
    const cache = new NvdCache(context.globalState);
    stage = await vscode.window.withProgress(
      { location: vscode.ProgressLocation.Notification, title: 'Security Architecture: checking dependencies against NVD', cancellable: true },
      async (progress, token) => {
        token.onCancellationRequested(() => abort.abort());
        let last = 0;
        return runVulnerabilityStage(local.technology, local.scan.workspaceName, {
          client: new NvdClient({ apiKey, signal: abort.signal }),
          cache,
          signal: abort.signal,
          onProgress: (message, done, total) => {
            progress.report({ message: stripControlCharacters(`${message} (${done}/${total})`), increment: total > 0 ? ((done - last) / total) * 100 : 0 });
            last = done;
          },
        });
      }
    );
  }

  const unified = assembleUnifiedAssessment(local, stage);
  channel.clear();
  for (const line of formatUnifiedReport(unified)) channel.appendLine(redactSecrets(line, apiKey));
  channel.show(true);
  const summary = stripControlCharacters(formatUnifiedSummary(unified));
  if (stage.status === 'completed' || (stage.status === 'not-run' && !hasQueryableDependencies(local.technology))) vscode.window.showInformationMessage(summary);
  else vscode.window.showWarningMessage(summary);
}
