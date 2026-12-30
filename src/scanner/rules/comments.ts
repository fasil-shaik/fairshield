export interface MaskCommentOptions {
  readonly maskHeredocs?: boolean;
}

/**
 * String-, heredoc-, and line-comment-aware comment masking for static rule packs.
 * Preserves newline characters so reported line numbers remain exact.
 */
export function maskCodeComments(
  content: string,
  relativePath: string,
  options: MaskCommentOptions = {},
): string {
  const isPy = /\.py$/i.test(relativePath);
  const isRb = /\.rb$/i.test(relativePath);
  const isPhp = /\.php$/i.test(relativePath);
  const isGo = /\.go$/i.test(relativePath);
  const isRust = /\.rs$/i.test(relativePath);
  const isSh = /\.(?:sh|bash|zsh|ksh)$/i.test(relativePath);
  const isCStyle = /\.(?:[cm]?[jt]sx?|php|java|go|rs|c|cpp|cc|h|hpp|cs)$/i.test(relativePath);

  if (!isPy && !isRb && !isSh && !isCStyle) return content;

  const out: string[] = [];
  const len = content.length;
  let i = 0;

  const pushMasked = (ch: string): void => {
    out.push(ch === '\n' || ch === '\r' ? ch : ' ');
  };

  const pushHeredocChar = (ch: string): void => {
    if (options.maskHeredocs) {
      pushMasked(ch);
    } else {
      out.push(ch);
    }
  };

  const consumeHeredocBody = (tag: string, allowIndent: boolean, allowPhpSemi: boolean): void => {
    // Finish the opening line first (preserving any code like `;` or `| cmd`)
    while (i < len && content[i] !== '\n') {
      out.push(content[i]!);
      i++;
    }
    if (i < len && content[i] === '\n') {
      out.push(content[i]!);
      i++;
    }
    while (i < len) {
      const lineEndIdx = content.indexOf('\n', i);
      const lineEnd = lineEndIdx === -1 ? len : lineEndIdx;
      const line = content.slice(i, lineEnd).replace(/\r$/, '');
      const trimmed = allowIndent ? line.replace(/^\s+/, '') : line;
      const isClosing = allowPhpSemi
        ? trimmed === tag || trimmed === `${tag};`
        : trimmed === tag;
      for (let k = i; k < lineEnd; k++) {
        if (isClosing) {
          out.push(content[k]!);
        } else {
          pushHeredocChar(content[k]!);
        }
      }
      i = lineEnd;
      if (i < len && content[i] === '\n') {
        out.push(content[i]!);
        i++;
      }
      if (isClosing) break;
    }
  };

  while (i < len) {
    const ch = content[i]!;
    const atLineStart = i === 0 || content[i - 1] === '\n';

    // Ruby =begin ... =end block comment
    if (isRb && atLineStart && content.startsWith('=begin', i) && (i + 6 >= len || /\s/.test(content[i + 6]!))) {
      while (i < len) {
        if ((i === 0 || content[i - 1] === '\n') && content.startsWith('=end', i) && (i + 4 >= len || /[\r\n\s]/.test(content[i + 4]!))) {
          while (i < len && content[i] !== '\n') {
            pushMasked(content[i]!);
            i++;
          }
          break;
        }
        pushMasked(content[i]!);
        i++;
      }
      continue;
    }

    // PHP heredoc / nowdoc: <<<EOD, <<<'EOD', <<<"EOD"
    if (isPhp && ch === '<' && content.startsWith('<<<', i)) {
      const m = /^<<<[ \t]*(?:(['"])([A-Za-z_]\w*)\1|([A-Za-z_]\w*))[ \t]*\r?(?:\n|$)/.exec(content.slice(i, i + 128));
      const tag = m?.[2] ?? m?.[3];
      if (tag) {
        consumeHeredocBody(tag, true, true);
        continue;
      }
    }

    // Ruby heredoc: <<EOD, <<-EOD, <<~EOD
    if (isRb && ch === '<' && content[i + 1] === '<' && content[i + 2] !== '<' && content[i + 2] !== '=') {
      const prev = i > 0 ? content[i - 1]! : '';
      if (!/[a-zA-Z0-9_)\]]/.test(prev)) {
        const m = /^<<([-~]?)(?:(['"`])([A-Za-z_]\w*)\2|([A-Za-z_]\w*))/.exec(content.slice(i, i + 128));
        const tag = m?.[3] ?? m?.[4];
        if (tag) {
          consumeHeredocBody(tag, Boolean(m?.[1]), false);
          continue;
        }
      }
    }

    // Shell heredoc: <<EOF, <<-EOF, <<'EOF', <<"EOF" (not <<< here-string)
    if (isSh && ch === '<' && content[i + 1] === '<' && content[i + 2] !== '<') {
      const m = /^<<(-?)[ \t]*(?:(['"])([A-Za-z_]\w*)\2|([A-Za-z_]\w*))/.exec(content.slice(i, i + 128));
      const tag = m?.[3] ?? m?.[4];
      if (tag) {
        consumeHeredocBody(tag, m?.[1] === '-', false);
        continue;
      }
    }

    // C-style line comment //
    if (isCStyle && ch === '/' && content[i + 1] === '/') {
      while (i < len && content[i] !== '\n') {
        pushMasked(content[i]!);
        i++;
      }
      continue;
    }

    // Hash line comment # (Python, Ruby, PHP, Shell; skip #! shebang)
    if ((isPy || isRb || isPhp || isSh) && ch === '#' && content[i + 1] !== '!') {
      while (i < len && content[i] !== '\n') {
        pushMasked(content[i]!);
        i++;
      }
      continue;
    }

    // C-style block comment /* ... */ (nested in Rust, unterminated masked to EOF)
    if (isCStyle && ch === '/' && content[i + 1] === '*') {
      pushMasked(content[i]!);
      pushMasked(content[i + 1]!);
      i += 2;
      let depth = 1;
      while (i < len && depth > 0) {
        if (isRust && content[i] === '/' && content[i + 1] === '*') {
          pushMasked(content[i]!);
          pushMasked(content[i + 1]!);
          i += 2;
          depth++;
        } else if (content[i] === '*' && content[i + 1] === '/') {
          pushMasked(content[i]!);
          pushMasked(content[i + 1]!);
          i += 2;
          depth--;
        } else {
          pushMasked(content[i]!);
          i++;
        }
      }
      continue;
    }

    // Python triple-quoted docstrings / strings (skip f-strings like f"""SELECT ... {x}""")
    if (isPy && (content.startsWith('"""', i) || content.startsWith("'''", i))) {
      const quote = content.slice(i, i + 3);
      const prev = i > 0 ? content[i - 1]! : '';
      const prevPrev = i > 1 ? content[i - 2]! : '';
      const isFString = (prev === 'f' || prev === 'F') && !/[a-zA-Z0-9_]/.test(prevPrev);
      if (!isFString) {
        pushMasked(content[i]!);
        pushMasked(content[i + 1]!);
        pushMasked(content[i + 2]!);
        i += 3;
        while (i < len) {
          if (content[i] === '\\' && i + 1 < len) {
            pushMasked(content[i]!);
            pushMasked(content[i + 1]!);
            i += 2;
          } else if (content.startsWith(quote, i)) {
            pushMasked(content[i]!);
            pushMasked(content[i + 1]!);
            pushMasked(content[i + 2]!);
            i += 3;
            break;
          } else {
            pushMasked(content[i]!);
            i++;
          }
        }
        continue;
      }
    }

    // String literals: copy verbatim so /* or # inside strings never starts a comment
    if (ch === '"' || ch === "'" || ch === '`') {
      const quote = ch;
      const rawBackticks = isGo && quote === '`';
      out.push(ch);
      i++;
      while (i < len) {
        const sc = content[i]!;
        out.push(sc);
        i++;
        if (!rawBackticks && sc === '\\' && i < len) {
          out.push(content[i]!);
          i++;
        } else if (sc === quote) {
          break;
        }
      }
      continue;
    }

    out.push(ch);
    i++;
  }

  return out.join('');
}
