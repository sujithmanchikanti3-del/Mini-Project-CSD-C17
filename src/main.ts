import * as vscode from 'vscode';
import * as v06 from './extension';
import { registerVulnerabilityCommands } from './vulnerability/vulnerabilityCommands';

/**
 * V0.7 extension entry point. It runs the unchanged V0.6 activation (the "Analyze Project" command) and then adds
 * the separate, opt-in vulnerability commands. Keeping this in its own file leaves src/extension.ts untouched.
 */
export function activate(context: vscode.ExtensionContext): void {
  v06.activate(context);
  registerVulnerabilityCommands(context);
}

export function deactivate(): void {
  v06.deactivate();
}
