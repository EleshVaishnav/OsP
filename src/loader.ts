/**
 * Fail-closed domain contract & adapter bundle loader (src/loader.ts).
 * Lets `main.ts` load a real domain schema, visibility policies, adapters,
 * and source-row reader at startup across server, mcp, reconciler, and cli modes.
 * Uses standard ESM dynamic import() — zero eval/exec/child_process.
 */

import path from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  err,
  isValidIdentifier,
  ok,
  type ActionTypeDef,
  type LinkTypeDef,
  type ObjectTypeDef,
  type Result,
} from './contract/index.js';
import type { VisibilityPolicyRegistry } from './policy/index.js';
import { validateAdapterRegistration, type AdapterSpec } from './adapters/index.js';
import type { SourceRowReader } from './ledger/index.js';
import type { SqlClientLike } from './ledger/pg-store.js';

export interface VisraDomainBundle {
  readonly name: string;
  readonly objectTypes: readonly ObjectTypeDef[];
  readonly linkTypes: readonly LinkTypeDef[];
  readonly actionTypes: readonly ActionTypeDef[];
  readonly policies: VisibilityPolicyRegistry;
  readonly adapters: ReadonlyMap<string, AdapterSpec>;
  readonly createSourceReader: (readOnlyPool: SqlClientLike) => SourceRowReader;
}

export interface ValidatedDomainBundle {
  readonly name: string;
  readonly objectTypes: Map<string, ObjectTypeDef>;
  readonly linkTypes: readonly LinkTypeDef[];
  readonly actionTypes: Map<string, ActionTypeDef>;
  readonly policies: VisibilityPolicyRegistry;
  readonly adapters: Map<string, AdapterSpec>;
  readonly createSourceReader: (readOnlyPool: SqlClientLike) => SourceRowReader;
}

/**
 * Validates every invariant on a domain bundle before admitting traffic (fail-closed).
 */
export function validateDomainBundle(bundle: VisraDomainBundle): Result<ValidatedDomainBundle> {
  if (!bundle.name || !bundle.name.trim()) {
    return err('INVALID_PARAMS', 'Domain bundle must declare a non-empty name');
  }
  if (!Array.isArray(bundle.objectTypes) || bundle.objectTypes.length === 0) {
    return err('INVALID_PARAMS', 'Domain bundle must register at least one ObjectTypeDef');
  }

  const objectTypes = new Map<string, ObjectTypeDef>();
  for (const ot of bundle.objectTypes) {
    if (!isValidIdentifier(ot.typeName)) {
      return err('INVALID_IDENTIFIER', `Invalid object typeName "${ot.typeName}"`);
    }
    if (!isValidIdentifier(ot.backingTable)) {
      return err('INVALID_IDENTIFIER', `Invalid backingTable "${ot.backingTable}" on "${ot.typeName}"`);
    }
    if (objectTypes.has(ot.typeName)) {
      return err('INVALID_PARAMS', `Duplicate ObjectTypeDef "${ot.typeName}"`);
    }
    if (!ot.fields[ot.primaryKey]) {
      return err(
        'INVALID_PARAMS',
        `ObjectTypeDef "${ot.typeName}" primaryKey "${ot.primaryKey}" missing from fields`,
      );
    }
    for (const mf of ot.markingFields) {
      if (!ot.fields[mf]) {
        return err(
          'INVALID_PARAMS',
          `ObjectTypeDef "${ot.typeName}" markingField "${mf}" missing from fields`,
        );
      }
    }
    objectTypes.set(ot.typeName, ot);
  }

  for (const link of bundle.linkTypes) {
    if (!objectTypes.has(link.fromType) || !objectTypes.has(link.toType)) {
      return err(
        'INVALID_PARAMS',
        `Link "${link.linkName}" references unregistered type (${link.fromType} -> ${link.toType})`,
      );
    }
  }

  const actionTypes = new Map<string, ActionTypeDef>();
  const adapters = new Map<string, AdapterSpec>();
  for (const at of bundle.actionTypes) {
    if (!isValidIdentifier(at.actionName)) {
      return err('INVALID_IDENTIFIER', `Invalid actionName "${at.actionName}"`);
    }
    if (actionTypes.has(at.actionName)) {
      return err('INVALID_PARAMS', `Duplicate ActionTypeDef "${at.actionName}"`);
    }
    if (!objectTypes.has(at.targetType)) {
      return err(
        'INVALID_PARAMS',
        `Action "${at.actionName}" targets unregistered type "${at.targetType}"`,
      );
    }
    if (!at.params[at.targetParam]) {
      return err(
        'INVALID_PARAMS',
        `Action "${at.actionName}" targetParam "${at.targetParam}" missing from params`,
      );
    }
    if (at.requiredRoles.length === 0) {
      return err(
        'MISSING_POLICY',
        `Action "${at.actionName}" declares empty requiredRoles (fail-closed)`,
      );
    }

    if (at.adapterTier !== 'local_only') {
      const adapter = bundle.adapters.get(at.actionName);
      if (!adapter) {
        return err(
          'NO_WRITEBACK_ADAPTER',
          `Action "${at.actionName}" (${at.adapterTier}) has no registered adapter`,
        );
      }
      const checked = validateAdapterRegistration(adapter);
      if (!checked.ok) return checked;
      if (checked.value.tier !== at.adapterTier) {
        return err(
          'NO_WRITEBACK_ADAPTER',
          `Adapter "${checked.value.adapterName}" tier "${checked.value.tier}" does not match action "${at.actionName}" tier "${at.adapterTier}"`,
        );
      }
      adapters.set(at.actionName, checked.value);
    }
    actionTypes.set(at.actionName, at);
  }

  if (typeof bundle.policies?.getPolicy !== 'function') {
    return err('MISSING_POLICY', 'Domain bundle must provide policies.getPolicy()');
  }
  if (typeof bundle.createSourceReader !== 'function') {
    return err('INVALID_PARAMS', 'Domain bundle must provide createSourceReader()');
  }

  return ok({
    name: bundle.name,
    objectTypes,
    linkTypes: bundle.linkTypes,
    actionTypes,
    policies: bundle.policies,
    adapters,
    createSourceReader: bundle.createSourceReader,
  });
}

/**
 * Loads and validates a compiled ESM contract module from disk (`VISRA_CONTRACT_MODULE`).
 * Accepts either a default-exported VisraDomainBundle or a named `createDomainBundle()` factory.
 */
export async function loadDomainBundleFromPath(
  modulePath: string,
): Promise<Result<ValidatedDomainBundle>> {
  if (!modulePath || !modulePath.trim()) {
    return err('INVALID_PARAMS', 'Contract module path must be non-empty');
  }
  const resolved = path.resolve(process.cwd(), modulePath);
  const url = pathToFileURL(resolved).href;

  let mod: Record<string, unknown>;
  try {
    mod = (await import(url)) as Record<string, unknown>;
  } catch (e) {
    return err(
      'INVALID_PARAMS',
      `Failed to import contract module "${resolved}": ${e instanceof Error ? e.message : String(e)}`,
    );
  }

  let candidate: unknown = mod['default'];
  if (!candidate && typeof mod['createDomainBundle'] === 'function') {
    candidate = await (mod['createDomainBundle'] as () => unknown)();
  }
  if (!candidate || typeof candidate !== 'object') {
    return err(
      'INVALID_PARAMS',
      `Contract module "${resolved}" must export a default VisraDomainBundle or createDomainBundle()`,
    );
  }

  return validateDomainBundle(candidate as VisraDomainBundle);
}
