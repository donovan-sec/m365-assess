/**
 * Preflight checks for m365-assess
 * Validates all prerequisites before running the assessment
 */

import { spawnSync } from 'child_process';
import fs from 'fs';
import path from 'path';
import { logStage, logError, logSuccess, fileExists, dirExists } from './utils.js';

/**
 * Check if a command exists in PATH
 * @param {string} command - Command to check
 * @returns {boolean} True if command exists
 */
function commandExists(command) {
  // Array args, no shell: command name is never interpolated into a shell string.
  const result = spawnSync('which', [command], { stdio: 'pipe' });
  return result.status === 0;
}

/**
 * Get version of a command
 * @param {string} command - Command to check
 * @param {string} versionFlag - Flag to get version (default: --version)
 * @returns {string|null} Version string or null
 */
function getVersion(command, versionFlag = '--version') {
  const result = spawnSync(command, [versionFlag], { stdio: 'pipe', encoding: 'utf8' });
  if (result.status !== 0 || !result.stdout) return null;
  return result.stdout.trim().split('\n')[0];
}

/**
 * Check if a PowerShell module is installed
 * @param {string} moduleName - Name of the PowerShell module
 * @returns {boolean} True if module is installed
 */
function isPowerShellModuleInstalled(moduleName) {
  // moduleName is bound to a PowerShell parameter, not interpolated into the command text.
  const script =
    'param($Name) Get-Module -ListAvailable -Name $Name | Select-Object -First 1 -ExpandProperty Name';
  const result = spawnSync(
    'pwsh',
    ['-NoProfile', '-NonInteractive', '-Command', script, '-Name', moduleName],
    { stdio: 'pipe', encoding: 'utf8' }
  );
  if (result.status !== 0 || !result.stdout) return false;
  return result.stdout.trim() === moduleName;
}

/**
 * Install PowerShell modules required for full M365 coverage
 * @param {string[]} modules - Array of module names to install
 * @returns {boolean} True if installation succeeded
 */
function installPowerShellModules(modules) {
  const script =
    'param($Name) Install-Module -Name $Name -Force -AllowClobber -Scope CurrentUser -ErrorAction Stop';
  for (const moduleName of modules) {
    const result = spawnSync(
      'pwsh',
      ['-NoProfile', '-NonInteractive', '-Command', script, '-Name', moduleName],
      { stdio: 'pipe' }
    );
    if (result.status !== 0) return false;
  }
  return true;
}

/**
 * Find ScubaGear module manifest
 * @param {string} scubagearPath - Path to ScubaGear clone
 * @returns {string|null} Path to module manifest or null
 */
function findScubaGearModule(scubagearPath) {
  // Common locations for ScubaGear module manifest
  const possiblePaths = [
    path.join(scubagearPath, 'PowerShell', 'ScubaGear', 'ScubaGear.psd1'),
    path.join(scubagearPath, 'ScubaGear.psd1'),
    path.join(scubagearPath, 'src', 'ScubaGear.psd1'),
  ];

  for (const p of possiblePaths) {
    if (fileExists(p)) {
      return p;
    }
  }

  // Fall back to a native recursive walk (no shell, no `find`/`head` pipeline).
  return findFileRecursive(scubagearPath, 'ScubaGear.psd1');
}

/**
 * Recursively search a directory for the first file matching a name.
 * Pure fs walk — never shells out, so paths with quotes or shell metacharacters
 * are handled as literal strings.
 * @param {string} root - Directory to search
 * @param {string} targetName - Exact filename to find
 * @returns {string|null} Absolute path to the first match, or null
 */
function findFileRecursive(root, targetName) {
  let entries;
  try {
    entries = fs.readdirSync(root, { withFileTypes: true });
  } catch {
    return null;
  }

  for (const entry of entries) {
    const full = path.join(root, entry.name);
    if (entry.isFile() && entry.name === targetName) {
      return full;
    }
    if (entry.isDirectory() && !entry.isSymbolicLink()) {
      const found = findFileRecursive(full, targetName);
      if (found) return found;
    }
  }

  return null;
}

/**
 * Run all preflight checks
 * @param {object} config - Configuration object from args
 * @returns {object} Preflight results including discovered paths
 */
export function runPreflightChecks(config) {
  logStage('Preflight', 'Running prerequisite checks...');

  const errors = [];
  const warnings = [];
  const results = {
    scubagearModulePath: null,
    docxTemplatePath: null,
  };

  // Check PowerShell 7+
  if (!commandExists('pwsh')) {
    errors.push('PowerShell 7+ (pwsh) is not installed. Install with: brew install powershell/tap/powershell');
  } else {
    const version = getVersion('pwsh');
    logStage('Preflight', `Found pwsh: ${version}`);
  }

  // Pandoc no longer required - using native DOCX generation

  // Check ScubaGear clone exists
  if (!dirExists(config.scubagearPath)) {
    errors.push(`ScubaGear not found at: ${config.scubagearPath}`);
    errors.push('Clone ScubaGear with: git clone https://github.com/cisagov/ScubaGear.git');
  } else {
    // Find ScubaGear module
    const modulePath = findScubaGearModule(config.scubagearPath);
    if (!modulePath) {
      errors.push(`ScubaGear module manifest (ScubaGear.psd1) not found in: ${config.scubagearPath}`);
    } else {
      results.scubagearModulePath = modulePath;
      logStage('Preflight', `Found ScubaGear module: ${modulePath}`);
    }
  }

  // Check templates directory
  if (!dirExists(config.templatesDir)) {
    errors.push(`Templates directory not found: ${config.templatesDir}`);
  } else {
    // Check DOCX template (used for direct generation)
    const docxTemplate = path.join(config.templatesDir, 'report_template.docx');
    if (!fileExists(docxTemplate)) {
      errors.push(`DOCX template not found: ${docxTemplate}`);
      errors.push('The template should be a Word document with docxtemplater tags');
    } else {
      results.docxTemplatePath = docxTemplate;
      logStage('Preflight', `Found DOCX template: ${docxTemplate}`);
    }
  }

  // Check PowerShell modules for full product coverage
  const optionalModules = [
    { name: 'Microsoft.PowerApps.PowerShell', purpose: 'PowerPlatform' },
    { name: 'Microsoft.Online.SharePoint.PowerShell', purpose: 'SharePoint Online' },
  ];

  const missingModules = [];
  for (const module of optionalModules) {
    if (!isPowerShellModuleInstalled(module.name)) {
      missingModules.push(module);
    }
  }

  if (missingModules.length > 0) {
    // Attempt to install missing modules
    const moduleNames = missingModules.map(m => m.name);
    installPowerShellModules(moduleNames);
    
    // Recheck after install attempt
    const stillMissing = [];
    for (const module of missingModules) {
      if (!isPowerShellModuleInstalled(module.name)) {
        stillMissing.push(module);
      }
    }
    
    if (stillMissing.length > 0) {
      const skipped = stillMissing.map(m => m.purpose).join(', ');
      logStage('Preflight', `Optional modules unavailable (${skipped}) - these products will be skipped`);
    } else {
      logSuccess('Preflight', 'All M365 product modules installed - full coverage enabled');
    }
  } else {
    logSuccess('Preflight', 'All M365 product modules present - full coverage enabled');
  }

  // Check previous bundle if specified
  if (config.previousPath) {
    if (!fileExists(config.previousPath)) {
      warnings.push(`Previous bundle not found: ${config.previousPath} - Score movement will not be available`);
    } else {
      logStage('Preflight', `Found previous bundle: ${config.previousPath}`);
    }
  }

  // Create output directory if it doesn't exist
  if (!dirExists(config.outputDir)) {
    try {
      fs.mkdirSync(config.outputDir, { recursive: true });
      logStage('Preflight', `Created output directory: ${config.outputDir}`);
    } catch (err) {
      errors.push(`Failed to create output directory: ${config.outputDir} - ${err.message}`);
    }
  }

  // Report warnings
  for (const warning of warnings) {
    console.warn(`\x1b[33m[Preflight] WARNING: ${warning}\x1b[0m`);
  }

  // Report errors and exit if any
  if (errors.length > 0) {
    logError('Preflight', 'Prerequisite checks failed:');
    for (const error of errors) {
      console.error(`  - ${error}`);
    }
    process.exit(1);
  }

  logSuccess('Preflight', 'All prerequisite checks passed');

  return results;
}
