// SPDX-License-Identifier: Apache-2.0
// Minimal argument parser. Positional args + long/short flags.
// Hand-rolled to avoid a runtime dep on commander/yargs.

export interface FlagSpec {
  readonly name: string;
  readonly alias?: string;
  readonly required: boolean;
  readonly takesValue: boolean;
  readonly description: string;
}

export interface ParsedArgs {
  readonly positional: ReadonlyArray<string>;
  readonly flags: ReadonlyMap<string, string | true>;
}

export class ArgsError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ArgsError";
  }
}

export function parseArgs(argv: ReadonlyArray<string>, specs: ReadonlyArray<FlagSpec>): ParsedArgs {
  const byName = new Map<string, FlagSpec>();
  for (const s of specs) {
    byName.set(s.name, s);
    if (s.alias !== undefined) byName.set(s.alias, s);
  }
  const positional: string[] = [];
  const flags = new Map<string, string | true>();
  let i = 0;
  while (i < argv.length) {
    const arg = argv[i]!;
    if (arg === "--") {
      for (let j = i + 1; j < argv.length; j++) positional.push(argv[j]!);
      break;
    }
    if (arg.startsWith("-")) {
      const spec = byName.get(arg);
      if (spec === undefined) {
        // --help and -h are universal — never an error here; caller checks.
        if (arg === "--help" || arg === "-h") {
          flags.set("--help", true);
          i += 1;
          continue;
        }
        throw new ArgsError(`unknown flag: ${arg}`);
      }
      if (spec.takesValue) {
        const value = argv[i + 1];
        if (value === undefined || value.startsWith("-")) {
          throw new ArgsError(`flag ${spec.name} requires a value`);
        }
        flags.set(spec.name, value);
        i += 2;
      } else {
        flags.set(spec.name, true);
        i += 1;
      }
    } else {
      positional.push(arg);
      i += 1;
    }
  }
  if (!flags.has("--help")) {
    for (const s of specs) {
      if (s.required && s.takesValue && !flags.has(s.name)) {
        throw new ArgsError(`required flag missing: ${s.name}`);
      }
    }
  }
  return { positional, flags };
}

export function flagValue(args: ParsedArgs, name: string): string | undefined {
  const v = args.flags.get(name);
  if (v === undefined || v === true) return undefined;
  return v;
}

export function hasFlag(args: ParsedArgs, name: string): boolean {
  return args.flags.get(name) === true;
}

export function formatHelp(
  usage: string,
  specs: ReadonlyArray<FlagSpec>,
  description?: string,
): string {
  const lines: string[] = [];
  if (description !== undefined) {
    lines.push(description);
    lines.push("");
  }
  lines.push(`Usage: ${usage}`);
  if (specs.length > 0) {
    lines.push("");
    lines.push("Options:");
    const labels = specs.map((s) => (s.alias !== undefined ? `${s.alias}, ${s.name}` : `    ${s.name}`));
    const maxLabel = Math.max(...labels.map((l) => l.length));
    for (let i = 0; i < specs.length; i++) {
      const s = specs[i]!;
      const label = labels[i]!;
      const valueHint = s.takesValue ? " <value>" : "";
      const req = s.required ? " (required)" : "";
      lines.push(`  ${label.padEnd(maxLabel)}${valueHint.padEnd(10)}  ${s.description}${req}`);
    }
  }
  return lines.join("\n");
}
