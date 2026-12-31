using System.Runtime.CompilerServices;
using System.Text.RegularExpressions;

using Halation.Core.Model;
using Halation.Core.Recovery;

namespace Halation.Core.Rules;

/// <summary>
/// Injection sinks, unsafe deserialisation, and weak cryptography.
/// </summary>
/// <remarks>
/// These rules look for a dangerous operation fed by interpolated or concatenated input,
/// rather than for the operation alone. Flagging every call to a query method would bury the
/// real findings; the composition is what makes it exploitable.
/// </remarks>
public static class CodeSafetyRules
{
    /// <summary>
    /// A bare <c>Name = 1234,</c> line, which is an enum member rather than a use of
    /// whatever the name refers to. Declared before the rules that reference it so static
    /// initialisation sees it set.
    /// </summary>
    private static readonly Regex EnumMemberDeclaration = PatternRule.Compile(
        """^\s*\w+\s*=\s*(?:0x[0-9a-fA-F]+|\d+)\s*,?\s*$""");

    /// <summary>
    /// A printf-style placeholder such as <c>%d</c> or <c>%1$s</c>, or a backslash escape. Neither
    /// is a letter of the text, and both would read as a lower-case letter in a capitalised label.
    /// </summary>
    private static readonly Regex PlaceholderOrEscape = PatternRule.Compile(
        """%[-+#0-9.$]*[A-Za-z]|\\.""");

    /// <summary>
    /// A word of four or more letters standing between spaces, allowing punctuation at either
    /// end. Letters in any script count, so <c>KONTEXTMENÜS</c> is a word; a slash, digit or
    /// hyphen inside the run means it is not one.
    /// </summary>
    private static readonly Regex LongWord = PatternRule.Compile(
        """(?<!\S)\p{P}*\p{L}{4,}\p{P}*(?!\S)""");

    /// <summary>Remembers each string's answer under where it opens. See <c>IsCapitalisedLabel</c>.</summary>
    private static readonly object CapitalisedLabelKey = new();

    /// <summary>
    /// Whether a match is a word inside a sentence rather than an algorithm name.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The test is the string the match sits in, not the characters beside it. An algorithm
    /// name is a bare token however it is written: <c>"des"</c>, <c>"des-ede3-cbc"</c>,
    /// <c>"DES/ECB/PKCS5Padding"</c>. A sentence has spaces in it. Checking only the adjacent
    /// characters was tried first and let three matches through, because a translated line
    /// holds the word several times and only one of them needs to sit against punctuation.
    /// </para>
    /// <para>
    /// Confined to quoted text, so ordinary code naming a cipher is untouched. An algorithm is
    /// written <c>DES</c> or <c>des</c> and never <c>Des</c>, so title case is a sentence
    /// beginning rather than a cipher: two of the three that survived the first attempt were
    /// "Des privilèges administrateur…".
    /// </para>
    /// <para>
    /// A match with no lower-case letter in it gets the stricter test in
    /// <see cref="IsCapitalisedLabel"/>, because <c>"DES"</c> written that way is exactly how
    /// code names the cipher. A space beside it is not enough: <c>"AES DES 3DES"</c> is a list
    /// of algorithms. But interface labels are often set in capitals, and a French addon's
    /// <c>"À L'HÔTEL DES VENTES"</c> is the auction house.
    /// </para>
    /// <para>
    /// A lower-case match is read outwards to the nearest quote on each side, stopping at the
    /// first space. Taking the whole quoted string first gave the same answer, but a long
    /// string holding many matches was copied once for each of them.
    /// </para>
    /// </remarks>
    private static bool IsWordInProse(Match match, RuleContext context)
    {
        if (Heuristics.StringLiteralStart(context, match.Index) is not { } opening)
        {
            return false;
        }

        if (!match.Value.Any(char.IsLower))
        {
            // The captured position is in the key, so each string is read once however many
            // matches it holds, which on a one-line bundle is the difference between linear and
            // quadratic.
            return context.TestLine(
                context.LineAt(match.Index),
                text => IsCapitalisedLabel(text, opening),
                (CapitalisedLabelKey, opening));
        }

        var line = context.LineFor(match);
        var at = context.OffsetInLine(match.Index);

        if (at <= 0 || at >= line.Length)
        {
            return false;
        }

        for (var i = at - 1; i >= 0 && line[i] is not ('"' or '\''); i--)
        {
            if (char.IsWhiteSpace(line[i]))
            {
                return true;
            }
        }

        for (var i = at; i < line.Length && line[i] is not ('"' or '\''); i++)
        {
            if (char.IsWhiteSpace(line[i]))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Whether the string that opens at <paramref name="opening"/> is a label set in capitals.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Two conditions on the whole string. It has no lower-case letter anywhere, so it is not
    /// code that happens to be quoted, and it holds a word of four or more letters that is not
    /// itself a cipher name, which a sentence does and <c>"DES"</c>, <c>"AES DES 3DES"</c> and
    /// <c>"DES/CBC/NOPADDING"</c> do not.
    /// </para>
    /// <para>
    /// Read from the opening quote to the one that closes it, honouring escapes the way
    /// <see cref="Heuristics.IsInsideStringLiteral"/> does, so the apostrophe in a
    /// double-quoted <c>L'HÔTEL</c> is part of the text rather than its end. Placeholders and
    /// escapes are blanked before the lower-case test, because
    /// <c>"EN ATTENTE DE L'HÔTEL DES VENTES %d"</c> is still all capitals.
    /// </para>
    /// </remarks>
    private static bool IsCapitalisedLabel(string line, int opening)
    {
        var quote = line[opening];
        var end = opening + 1;

        while (end < line.Length && line[end] != quote)
        {
            end += line[end] == '\\' ? 2 : 1;
        }

        var text = PlaceholderOrEscape.Replace(
            line[(opening + 1)..Math.Min(end, line.Length)], " ");

        return !text.Any(char.IsLower)
            && LongWord.Matches(text).Any(word => !WeakCipher.Pattern.IsMatch(word.Value));
    }

    /// <summary>The statement keyword a SQL match opens with. See <c>IsProseNotSql</c>.</summary>
    private static readonly Regex LeadingKeyword = PatternRule.Compile(
        """^\s*(SELECT|INSERT|UPDATE|DELETE|DROP)""",
        RegexOptions.IgnoreCase);

    /// <summary>A clause keyword beyond the opening one, which prose rarely carries.</summary>
    private static readonly Regex SecondClauseKeyword = PatternRule.Compile(
        """\b(WHERE|VALUES|SET|JOIN|GROUP\s+BY|ORDER\s+BY|HAVING|LIMIT|RETURNING)\b""",
        RegexOptions.IgnoreCase);

    /// <inheritdoc cref="SecretRules.All"/>
    public static IReadOnlyList<IRule> All =>
    [
        SqlInjection,
        DynamicCodeEvaluation,
        CommandInjection,
        UnsafeDeserialisation,
        WeakPasswordHashing,
        WeakCipher,
        InsecureRandomForSecurity,
        ArchiveExtractionWithoutPathCheck,
        UnverifiedToken,
        RequestPathReachesFile,
        RequestAddressIsFetched,
        ModelMayRunCode,
    ];

    private static PatternRule SqlInjection { get; } = new()
    {
        Id = "VC-CODE-001",
        Title = "SQL query built by string concatenation",
        Severity = Severity.Critical,
        UserSeverity = Severity.Medium,
        Category = FindingCategory.CodeSafety,
        Description =
            "A SQL statement is assembled from interpolated or concatenated values. If any part "
            + "of that comes from user input, the input is executed as SQL, which allows reading, "
            + "modifying, or destroying the whole database.",
        Remediation =
            "Use parameterised queries and pass values as parameters rather than building the "
            + "statement text. Every mainstream database library supports this, and it is not "
            + "meaningfully more work than concatenation.",
        // Requires the full statement shape (SELECT..FROM, UPDATE..SET) rather than a bare
        // keyword. Matching the keyword alone fired on ordinary English: a WPF trace string
        // reading "Default update trigger resolved to {1}" was reported as SQL injection
        // because "update" was followed by a format placeholder.
        UserDescription =
            "The application builds database commands by gluing text together. If any of that "
            + "text comes from something you opened or typed, a carefully crafted input can make it "
            + "run a different command than intended, which can expose or destroy the data this app "
            + "is holding.",
        UserRemediation ="Be careful about opening files from people you do not know in this application.",
        Pattern = PatternRule.Compile(
            """
            (?:SELECT\s+[\w*,.\s()`'"\[\]]{1,120}?\s+FROM\s
            |UPDATE\s+[\w.`'"\[\]]{1,60}\s+SET\s
            |INSERT\s+INTO\s+[\w.`'"\[\]]{1,60}
            |DELETE\s+FROM\s+[\w.`'"\[\]]{1,60}
            |DROP\s+TABLE\s+[\w.`'"\[\]]{1,60})
            # Quotes are allowed in the gap: SQL wraps interpolated values in them, as in
            # WHERE token = '${token}'. The statement shape above is what provides precision.
            [^;\r\n]{0,200}?
            (?:\$\{[^}]+\}|"\s*\+\s*\w|'\s*\+\s*\w|\+\s*\w+\s*\+|%s|\{\d+\}|\{\w+\})
            """,
            RegexOptions.IgnoreCase | RegexOptions.IgnorePatternWhitespace),
        Ignore = (match, context) =>
            Heuristics.IsInLineComment(context, match.Index) || IsProseNotSql(match.Value),
    };

    /// <summary>
    /// Distinguishes a SQL statement from an English sentence containing the same words.
    /// </summary>
    /// <remarks>
    /// Requiring the full statement shape was not enough on its own. A dependency-injection
    /// library's error message, "Unable to select single public constructor from
    /// implementation type {0}", satisfies SELECT..FROM followed by a placeholder and was
    /// reported as SQL injection.
    /// <para>
    /// Two signals separate them reliably: code that builds SQL almost always writes the
    /// keywords in upper case, and a real statement almost always carries a second clause
    /// keyword. Prose has neither. Either signal alone is enough to accept the match.
    /// </para>
    /// </remarks>
    private static bool IsProseNotSql(string matched)
    {
        var leading = LeadingKeyword.Match(matched);

        if (leading.Success && leading.Value.Trim() == leading.Value.Trim().ToUpperInvariant())
        {
            return false;
        }

        return !SecondClauseKeyword.IsMatch(matched);
    }

    private static PatternRule DynamicCodeEvaluation { get; } = new()
    {
        Id = "VC-CODE-002",
        Title = "Dynamic code evaluation on a constructed string",
        Severity = Severity.High,
        UserSeverity = Severity.High,
        Category = FindingCategory.CodeSafety,
        Description =
            "The application evaluates a string as code, and that string is built at runtime. "
            + "Any input reaching it is executed with the application's full privileges.",
        Remediation =
            "Replace the evaluation with an explicit branch or a lookup table. If the value is "
            + "data, parse it with a data parser such as JSON.parse rather than executing it.",
        UserDescription =
            "The application builds a piece of code as text and then runs it. If any part of that "
            + "text comes from a file you open or a server it talks to, then whoever controls that "
            + "content decides what runs on your machine.",
        UserRemediation ="Only open files from sources you trust in this application.",
        Pattern = PatternRule.Compile(
            """
            (?:\beval\s*\(\s*(?![)'"`]\s*\))
            |new\s+Function\s*\(
            |setTimeout\s*\(\s*["'`][^"'`]*\$\{
            |\bexec\s*\(\s*f["'])
            """,
            RegexOptions.IgnorePatternWhitespace),
        Ignore = (match, context) =>
            Heuristics.IsGeneratedCode(context.File.RelativePath)
            || Heuristics.IsInLineComment(context, match.Index),
    };

    /// <summary>
    /// The modules whose <c>exec</c> hands its argument to a shell, as the quoted specifier a
    /// require or an import names them by.
    /// </summary>
    private const string ShellModule = """["'](?:node:)?(?:child_process|shelljs)["']""";

    /// <summary>
    /// The right-hand side of an assignment that loads a shell module, however the require was
    /// wrapped: plain, inside a bundler's interop helper such as <c>__toESM(..)</c>, or as
    /// webpack writes it, <c>__webpack_require__(/*! child_process */ "child_process")</c>.
    /// </summary>
    private const string LoadsShellModule =
        $$"""=\s*(?:await\s+)?(?:[\w$.]+\s*\(\s*(?:/\*[^*]*\*/\s*)?)+{{ShellModule}}""";

    /// <summary>A quoted string on one line, with escapes honoured.</summary>
    private const string QuotedString = """(?:"(?:[^"\\\r\n]|\\.)*"|'(?:[^'\\\r\n]|\\.)*')""";

    /// <summary>
    /// A name a file gives to a shell module: <c>const cp = require("child_process")</c>,
    /// <c>this.shell = require("shelljs")</c> or <c>import * as cp from "node:child_process"</c>.
    /// </summary>
    private static readonly Regex ShellModuleName = PatternRule.Compile(
        $$"""
        (?<![\w$.])(?<name>[\w$]+(?:\.[\w$]+)*)\s*{{LoadsShellModule}}
        |import\s+(?:\*\s+as\s+)?(?<name>[\w$]+)\s+from\s*{{ShellModule}}
        """,
        RegexOptions.IgnorePatternWhitespace);

    /// <summary>
    /// <c>exec</c> or <c>execSync</c> taken out of a shell module under its own name, which is
    /// what makes a bare call to it the shell rather than some other function called exec.
    /// </summary>
    /// <remarks>
    /// The destructuring form is anchored on the word and looks back for the brace, rather than
    /// starting at every brace and reading forward, so a bundle costs one pass for the word.
    /// </remarks>
    private static readonly Regex ShellExecImport = PatternRule.Compile(
        $$"""
        (?<=\{[^{}]{0,200})\bexec(?:Sync)?\b[^{}]{0,200}\}\s*{{LoadsShellModule}}
        |import\s*\{[^{}]{0,200}\bexec(?:Sync)?\b[^{}]{0,200}\}\s*from\s*{{ShellModule}}
        |\bexec(?:Sync)?\s*{{LoadsShellModule}}\s*\)\s*\.\s*exec(?:Sync)?\b
        """,
        RegexOptions.IgnorePatternWhitespace);

    private static PatternRule CommandInjection { get; } = new()
    {
        Id = "VC-CODE-003",
        Title = "Shell command built from interpolated values",
        Severity = Severity.Critical,
        UserSeverity = Severity.High,
        Category = FindingCategory.CodeSafety,
        Description =
            "A shell command is assembled from interpolated or concatenated values. Because the "
            + "string goes to a shell, characters such as ; && | and backticks in the input start "
            + "new commands, which run with the application's privileges.",
        Remediation =
            "Pass the program and its arguments as a list rather than a single string, so no shell "
            + "parses it. In Node use execFile or spawn with an argument array; in .NET set "
            + "ProcessStartInfo.ArgumentList; in Python use subprocess with a list and shell=False.",
        UserDescription =
            "The application builds system commands by pasting values into them. If one of those "
            + "values comes from a file, a link, or a server response, someone who controls it can "
            + "get commands of their choosing to run on your computer.",
        UserRemediation ="Only open files and links from sources you trust in this application.",
        // Node's exec is reached four ways: off the module (child_process.exec, or a bundler's
        // child_process_1.exec), off a require, through the (0, x.exec)(..) call TypeScript and
        // Babel emit, and bare after const { exec } = require("child_process"). Only the first
        // used to be matched with concatenation, so the most common idiom, a bare
        // exec("ping " + req.query.host), let a test Express app score 100/100.
        //
        // Matching exec by name alone would pull in RegExp and SQLite, which both have an exec
        // that takes concatenated strings. The old template-literal branch already reported
        // both in a sweep of 13,000 node_modules files. IsSomeOtherExec keeps a call only when
        // the file binds that exec to a shell module. The concatenation must also reach
        // something other than another literal, since a long command split across lines is
        // still a constant.
        Pattern = PatternRule.Compile(
            $$"""
            (?<exec>
              (?:(?<module>require\s*\(\s*{{ShellModule}}\s*\))\.exec(?:Sync)?\s*\(
              |(?<![\w$.])(?<receiver>[\w$]+(?:\.[\w$]+)*)\.exec(?:Sync)?\s*\(
              |\(\s*0\s*,\s*(?<receiver>[\w$]+(?:\.[\w$]+)*)\.exec(?:Sync)?\s*\)\s*\(
              |(?<![\w$.\#])exec(?:Sync)?\s*\()
              \s*(?:`[^`]*\$\{|{{QuotedString}}(?:\s*\+\s*{{QuotedString}})*\s*\+\s*(?=[\w$(\[])))
            |os\.system\s*\(\s*(?:f["']|["'][^"']*["']\s*[%+])
            |subprocess\.\w+\([^)]*shell\s*=\s*True
            |Process\.Start\s*\(\s*[$"][^"]*\{
            """,
            RegexOptions.IgnorePatternWhitespace),
        Ignore = (match, context) =>
            Heuristics.IsInLineComment(context, match.Index) || IsSomeOtherExec(match, context),
    };

    /// <summary>
    /// Whether an <c>exec</c> call belongs to something other than a shell.
    /// </summary>
    /// <remarks>
    /// The answer comes from what the file binds. A file that never loads a shell module has no
    /// shell exec to call, whatever its functions are named, and a receiver counts as the shell
    /// only when the file assigns a shell module to that name. Bundlers name the binding after
    /// the module (<c>child_process_1</c>, <c>import_child_process.default</c>), so a receiver
    /// carrying the module's name is taken at its word, as <c>child_process.exec</c> always was.
    /// </remarks>
    private static bool IsSomeOtherExec(Match match, RuleContext context)
    {
        if (!match.Groups["exec"].Success || match.Groups["module"].Success)
        {
            return false;
        }

        var receiver = match.Groups["receiver"];

        if (receiver.Success && receiver.Value.Contains("child_process", StringComparison.Ordinal))
        {
            return false;
        }

        var imports = ShellImports.Of(context);

        return receiver.Success ? !imports.Names.Contains(receiver.Value) : !imports.ExecByName;
    }

    /// <summary>
    /// What one file binds to a shell module, read once and shared by every exec call in it.
    /// </summary>
    /// <remarks>
    /// Cached per file because the answer is a property of the file, and a bundle can hold
    /// thousands of calls to some exec that would otherwise each search it again.
    /// </remarks>
    private sealed class ShellImports
    {
        private static readonly ConditionalWeakTable<RuleContext, ShellImports> ByFile = new();

        private static readonly ShellImports None = new()
        {
            Names = new HashSet<string>(),
            ExecByName = false,
        };

        /// <summary>Names assigned a shell module, such as <c>cp</c> or <c>this.shell</c>.</summary>
        public required IReadOnlySet<string> Names { get; init; }

        /// <summary>Whether exec or execSync was imported under its own name.</summary>
        public required bool ExecByName { get; init; }

        public static ShellImports Of(RuleContext context) => ByFile.GetValue(context, Read);

        private static ShellImports Read(RuleContext context)
        {
            var content = context.Content;

            // Most files never name a shell module, and a substring search settles those without
            // running either pattern over the whole file.
            if (!content.Contains("child_process", StringComparison.Ordinal)
                && !content.Contains("shelljs", StringComparison.Ordinal))
            {
                return None;
            }

            try
            {
                return new ShellImports
                {
                    Names = ShellModuleName.Matches(content)
                        .Select(m => m.Groups["name"].Value)
                        .ToHashSet(StringComparer.Ordinal),
                    ExecByName = ShellExecImport.IsMatch(content),
                };
            }
            catch (RegexMatchTimeoutException)
            {
                // Reported as the rule not finishing on this file, the same as its own pattern
                // timing out, rather than guessed in either direction.
                throw new RuleTimeoutException(CommandInjection.Id, context.File.RelativePath);
            }
        }
    }

    private static PatternRule UnsafeDeserialisation { get; } = new()
    {
        Id = "VC-CODE-004",
        Title = "Unsafe deserialisation of untrusted data",
        Severity = Severity.High,
        UserSeverity = Severity.High,
        Category = FindingCategory.CodeSafety,
        Description =
            "The application uses a deserialiser that can construct arbitrary types and invoke "
            + "code while reading. A crafted payload can achieve code execution before the "
            + "application ever inspects the resulting object.",
        Remediation =
            "Use a data-only format and parser: System.Text.Json in .NET, yaml.safe_load in "
            + "Python, and never pickle for data that crosses a trust boundary.",
        UserDescription =
            "The application rebuilds saved data back into live objects without checking it "
            + "first. With this pattern, opening a file that somebody prepared for the purpose can "
            + "start their code running on your machine rather than simply loading their data.",
        UserRemediation ="Do not open project or save files sent to you by people you do not know.",
        Pattern = PatternRule.Compile(
            """
            (?:BinaryFormatter|NetDataContractSerializer|LosFormatter|ObjectStateFormatter
            |pickle\.loads?\s*\(
            |yaml\.load\s*\((?![^)]*SafeLoader)
            |TypeNameHandling\s*=\s*TypeNameHandling\.(?:All|Objects|Auto))
            """,
            RegexOptions.IgnorePatternWhitespace),
        // A runtime switch that turns the dangerous behaviour off is the mitigation, not the
        // vulnerability. Observed firing on the .NET runtimeconfig entry
        // "System.Runtime.Serialization.EnableUnsafeBinaryFormatterSerialization": false, which
        // is exactly the setting that disables it.
        Ignore = (match, context) =>
            context.TestLine(context.LineAt(match.Index), SwitchesSomethingOff)
            || Heuristics.IsInLineComment(context, match.Index),
    };

    private static bool SwitchesSomethingOff(string line) =>
        line.Contains(": false", StringComparison.OrdinalIgnoreCase)
        || line.Contains("=false", StringComparison.OrdinalIgnoreCase)
        || line.Contains("= false", StringComparison.OrdinalIgnoreCase);

    private static PatternRule WeakPasswordHashing { get; } = new()
    {
        Id = "VC-CODE-005",
        Title = "Password hashed with a fast general-purpose digest",
        Severity = Severity.High,
        UserSeverity = Severity.Medium,
        Category = FindingCategory.CodeSafety,
        Description =
            "Passwords are hashed with MD5 or SHA-1. These are designed to be fast, which is the "
            + "opposite of what password storage needs: commodity hardware tries billions of "
            + "candidates per second, so a stolen database of these hashes is cracked quickly.",
        Remediation =
            "Use a purpose-built password hash with a work factor: bcrypt, scrypt, or Argon2id. "
            + "In .NET, Rfc2898DeriveBytes with a high iteration count is acceptable.",
        UserDescription =
            "If you have an account with this application, your password is stored using a method "
            + "that modern hardware can work through very quickly. Should that store ever be "
            + "stolen, guessing your password from it is far easier than it should be.",
        UserRemediation ="Use a password here that you do not use anywhere else.",
        Pattern = PatternRule.Compile(
            """
            (?:MD5|SHA1|SHA-1)[^;\r\n]{0,80}?(?:password|passwd|pwd)
            |(?:password|passwd|pwd)[^;\r\n]{0,80}?(?:MD5|SHA1|SHA-1)
            """,
            RegexOptions.IgnoreCase | RegexOptions.IgnorePatternWhitespace),
        Ignore = (match, context) => Heuristics.IsInLineComment(context, match.Index),
    };

    private static PatternRule WeakCipher { get; } = new()
    {
        Id = "VC-CODE-006",
        Title = "Broken or misused cipher",
        Severity = Severity.Medium,
        UserSeverity = Severity.Medium,
        Category = FindingCategory.CodeSafety,
        Description =
            "The application uses DES, RC4, or ECB mode. DES and RC4 are broken, and ECB leaks "
            + "structure because identical plaintext blocks produce identical ciphertext blocks.",
        Remediation =
            "Use AES in an authenticated mode such as GCM, which provides both confidentiality "
            + "and tamper detection.",
        UserDescription =
            "The application protects some of its data with an encryption method that is no "
            + "longer considered sound. Whatever it is scrambling, which may include things you "
            + "have given it, is not as protected as the presence of encryption suggests.",
        Pattern = PatternRule.Compile(
            """(?:\bDES(?:CryptoServiceProvider)?\b|\bRC4\b|CipherMode\.ECB|MODE_ECB|["']AES-\d+-ECB["'])""",
            RegexOptions.IgnoreCase),
        Ignore = (match, context) =>
        {
            // TripleDES is weak but not broken in the same way, and shares the substring.
            if (match.Value.Contains("3DES", StringComparison.OrdinalIgnoreCase)
                || match.Value.Contains("TripleDES", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            // "des" is an ordinary word in German, French and Spanish, and a translated
            // interface carries hundreds of them: "Verwaltung des Kontextmenüs" is a menu
            // label, not a cipher. Found on a real application, where its translation bundle
            // produced 270 matches and twenty Medium findings, none of them real.
            //
            // A cipher name is never a word between two spaces. Lowercase does appear
            // legitimately, but as the whole quoted value ('des') or a hyphenated OpenSSL
            // spec ('des-ede3-cbc'), and neither of those is delimited this way.
            if (IsWordInProse(match, context))
            {
                return true;
            }

            // Naming a cipher is not using one. Observed firing on the members of
            // SharpZipLib's EncryptionAlgorithm enum, where "Des = 26113," is a declaration
            // of a value the library can recognise, not an algorithm the application chose.
            return context.TestLine(context.LineAt(match.Index), EnumMemberDeclaration.IsMatch)
                || Heuristics.IsInLineComment(context, match.Index);
        },
    };


    private static PatternRule InsecureRandomForSecurity { get; } = new()
    {
        Id = "VC-CODE-007",
        Title = "Security value generated from a predictable random source",
        Severity = Severity.High,
        UserSeverity = Severity.Medium,
        Category = FindingCategory.CodeSafety,
        Description =
            "A token, session identifier, or password is derived from a general-purpose random "
            + "number generator. These are seeded predictably and are not designed to resist "
            + "analysis, so an attacker who observes a few outputs can predict later ones.",
        Remediation =
            "Use a cryptographic generator: crypto.randomBytes in Node, secrets in Python, or "
            + "RandomNumberGenerator in .NET.",
        UserDescription =
            "The application generates security values such as tokens or reset links using a "
            + "shortcut that produces predictable results. Someone targeting your account could "
            + "work out a value they should not be able to guess.",
        Pattern = PatternRule.Compile(
            """
            (?:token|session|secret|password|nonce|salt|otp|verification|reset)
            \w*\s*[:=][^;\r\n]{0,60}?
            (?:Math\.random\s*\(|new\s+Random\s*\(|random\.(?:random|randint|choice)\s*\()
            """,
            RegexOptions.IgnoreCase | RegexOptions.IgnorePatternWhitespace),
    };

    private static PatternRule ArchiveExtractionWithoutPathCheck { get; } = new()
    {
        Id = "VC-CODE-008",
        Title = "Archive extracted without validating entry paths",
        Severity = Severity.High,
        UserSeverity = Severity.High,
        Category = FindingCategory.CodeSafety,
        Description =
            "The application writes archive entries to disk using the path stored in the archive. "
            + "An entry named with traversal segments escapes the destination directory and "
            + "overwrites arbitrary files, which is commonly used to plant a startup item or "
            + "replace a binary the user later runs.",
        Remediation =
            "Resolve each destination to its full path and confirm it is still inside the target "
            + "directory before writing. In .NET, ExtractToDirectory performs this check; manual "
            + "loops over entries do not.",
        UserDescription =
            "The application unpacks archive files without checking where the contents claim to "
            + "go. An archive built for the purpose can drop files outside the folder you expected, "
            + "anywhere the app can write, which is a known way to plant something that later runs.",
        UserRemediation ="Do not open zip or archive files from people you do not know in this application.",
        Pattern = PatternRule.Compile(
            """
            (?:entry\.FullName|entry\.filename|zipEntry\.Name|member\.name)
            [^;\r\n]{0,60}?(?:Path\.Combine|os\.path\.join|path\.join)
            """,
            RegexOptions.IgnoreCase | RegexOptions.IgnorePatternWhitespace),
    };

    /// <summary>
    /// A signed token read without checking who signed it.
    /// </summary>
    /// <remarks>
    /// Only the forms that say so outright: the option that switches verification off, the
    /// algorithm called none, and the function named for not doing it. A plain
    /// <c>jwt.decode(token)</c> in JavaScript does not verify either, but a browser reading its
    /// own token's expiry does exactly that and is right to.
    /// </remarks>
    private static PatternRule UnverifiedToken { get; } = new()
    {
        Id = "VC-CODE-009",
        Title = "Sign-in token accepted without checking its signature",
        Severity = Severity.High,
        UserSeverity = Severity.Medium,
        Category = FindingCategory.Auth,
        Description =
            "A JSON Web Token is decoded with signature checking switched off, or with the "
            + "algorithm none allowed. The signature is the only thing that shows the server issued "
            + "the token. Without it anybody can write one that says they are an administrator, and "
            + "everything read from it is whatever the sender chose.",
        Remediation =
            "Verify the token with the key it should be signed by, and name the algorithms you "
            + "accept: jwt.decode(token, key, algorithms=[\"RS256\"]) in Python, jwt.verify with an "
            + "algorithms list in Node. If you only need the header to choose a key, read just that "
            + "with get_unverified_header and verify before using anything else.",
        UserDescription =
            "The application checks who you are with a kind of digital pass, and this code reads the "
            + "pass without checking it is genuine. If that decides who gets in, somebody could "
            + "write a pass in your name and be treated as you.",
        UserRemediation = "Avoid keeping anything private in this application until it is fixed.",
        Pattern = PatternRule.Compile(
            """
            (?:["']verify_signature["']\s*:\s*False\b
            |\bjwt\.decode\s*\([^)\r\n]{0,200}\bverify\s*=\s*False\b
            |\balgorithms\s*[:=]\s*\[[^\]\r\n]{0,80}["']none["']
            |\bRequireSignedTokens\s*=\s*false\b
            |\.ParseUnverified\s*\()
            """,
            RegexOptions.IgnorePatternWhitespace),
        Ignore = (match, context) =>
            Heuristics.IsInLineComment(context, match.Index)
            || Heuristics.IsTestOrExampleFile(context.File.RelativePath)
            || context.TestContent(AlsoVerifiesTokens),
        Reference = "https://cwe.mitre.org/data/definitions/347.html",
    };

    /// <summary>
    /// Whether the same file goes on to verify. Reading a token unverified to learn which key it
    /// names, then checking it against that key, is the correct way to support several issuers.
    /// </summary>
    private static bool AlsoVerifiesTokens(string content) => VerifyingDecode.IsMatch(content);

    private static readonly Regex VerifyingDecode = PatternRule.Compile(
        """
        (?:\bjwt\.decode\s*\((?:(?!verify_signature|\bjwt\.|["']none["'])[^;]){0,300}?\balgorithms\s*=\s*\[?\s*["'\w](?!one["'])(?:(?!verify_signature|\bjwt\.)[^;]){0,120}?\)
        |\bjwt\.Parse(?:WithClaims)?\s*\()
        """,
        RegexOptions.IgnorePatternWhitespace);

    /// <summary>What a web framework calls the part of a request its sender wrote.</summary>
    private const string NodeRequestValue = """\breq(?:uest)?\.(?:params|query|body)\b""";

    /// <inheritdoc cref="NodeRequestValue"/>
    private const string PythonRequestValue =
        """\brequest\.(?:args|form|values|json|GET|POST|query_params|path_params)\b""";

    /// <summary>
    /// A path from a web request handed to the file system.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Path traversal was the most common named mistake in the npm and PyPI advisories rated high
    /// or critical between September and December 2026, after running out of resources, and
    /// nothing here looked for it outside archives.
    /// </para>
    /// <para>
    /// Only the direct form, where the request value is written inside the call. A value copied
    /// to a variable first may have been checked on the way, and following that is the deep
    /// pass's job. An uploaded file's own name counts as a request value, because the sender
    /// writes that too and neither Flask nor FastAPI cleans it.
    /// </para>
    /// </remarks>
    private static PatternRule RequestPathReachesFile { get; } = new()
    {
        Id = "VC-CODE-010",
        Title = "File path taken straight from a web request",
        Severity = Severity.High,
        UserSeverity = Severity.Medium,
        Category = FindingCategory.CodeSafety,
        Description =
            "A value from a web request, or the name a visitor gave an uploaded file, is used as "
            + "part of a file path. A name such as ../../.env walks out of the intended folder, so "
            + "whoever sends it can read, overwrite or delete any file the application can reach. "
            + "Joining it to a folder first does not help, because the join keeps the dots.",
        Remediation =
            "Resolve the finished path and check it is still inside the folder you meant before "
            + "opening it. For uploads, choose the stored name yourself. Flask has "
            + "send_from_directory and secure_filename for this, and Express takes a root option in "
            + "sendFile.",
        UserDescription =
            "This application lets whoever is talking to it choose which file it opens, without "
            + "checking the choice stays in the right folder. Somebody who can reach it could read "
            + "or replace files it was never meant to share.",
        UserRemediation =
            "Do not make this application reachable from the internet, and avoid running it on "
            + "shared or public networks.",
        Pattern = PatternRule.Compile(
            $$"""
            (?:\b(?:res|resp|response|reply)\.(?:sendFile|download)\s*\([^;\r\n]{0,120}?{{NodeRequestValue}}
            |\bfs(?:\.promises|p|Promises)?\.(?:readFile|writeFile|appendFile|unlink|rm|createReadStream|createWriteStream|readdir)(?:Sync)?\s*\([^;,\r\n]{0,40}(?:,[^;,\r\n]{0,60}){0,3}?{{NodeRequestValue}}(?=[^,;\r\n]*[,)])
            |\b(?:send_file|open|FileResponse)\s*\([^;\r\n]{0,80}?{{PythonRequestValue}}
            |\b(?:os\.path\.join\s*\(|open\s*\(\s*f["'])[^)\r\n]{0,80}?\b(?:file|upload|uploaded|uploaded_file|upload_file|f)\.filename\b
            |\bPath\.Combine\s*\([^;\r\n]{0,80}?\bRequest\.(?:Query|Form|RouteValues)\b)
            """,
            RegexOptions.IgnorePatternWhitespace),
        Ignore = (match, context) =>
            Heuristics.IsInLineComment(context, match.Index)
            || Heuristics.IsTestOrExampleFile(context.File.RelativePath)
            || CleansThePath(match.Value)
            || IsWrittenRatherThanNamed(match.Value)
            || SetsARoot(match, context),
        Reference = "https://owasp.org/www-community/attacks/Path_Traversal",
    };

    /// <summary>A call that reduces a path to a bare name, or replaces it, inside the match.</summary>
    private static bool CleansThePath(string matched) => PathCleaner.IsMatch(matched);

    private static readonly Regex PathCleaner = PatternRule.Compile(
        """(?:basename|secure_filename|sanitize|sanitise|parseInt|Number|\bint)\s*\(""",
        RegexOptions.IgnoreCase);

    /// <summary>
    /// Whether the request value is what gets written rather than where. In
    /// <c>fs.writeFile("notes.txt", req.body.text)</c> the path is a constant.
    /// </summary>
    private static bool IsWrittenRatherThanNamed(string matched) =>
        WritesToConstantPath.IsMatch(matched);

    private static readonly Regex WritesToConstantPath = PatternRule.Compile(
        """^fs[\w.]*\.(?:writeFile|appendFile)(?:Sync)?\s*\((?:(?!path\.(?:join|resolve)\s*\()[^,(])*(?:path\.(?:join|resolve)\s*\([^)]*\)\s*)?,""");

    /// <summary>
    /// Whether an Express call names a root folder, which makes it refuse to leave that folder.
    /// </summary>
    private static bool SetsARoot(Match match, RuleContext context)
    {
        if (!match.Value.Contains("sendFile", StringComparison.Ordinal)
            && !match.Value.Contains("download", StringComparison.Ordinal))
        {
            return false;
        }

        var end = match.Index + match.Length;
        var rest = context.Content.AsSpan(end, Math.Min(160, context.Content.Length - end));
        var stop = rest.IndexOf(';');

        return RootOption.IsMatch(stop < 0 ? rest : rest[..stop]);
    }

    private static readonly Regex RootOption = PatternRule.Compile("""\broot\s*:""");

    /// <summary>
    /// An address from a web request fetched by the server.
    /// </summary>
    /// <remarks>
    /// The whole address, as the first thing passed to the call. A request value further along,
    /// such as an identifier added to a fixed address, cannot choose which machine is contacted.
    /// </remarks>
    private static PatternRule RequestAddressIsFetched { get; } = new()
    {
        Id = "VC-CODE-011",
        Title = "Server fetches whatever address a web request names",
        Severity = Severity.High,
        UserSeverity = Severity.Medium,
        Category = FindingCategory.CodeSafety,
        Description =
            "The application takes a web address from a request and fetches it from the server. The "
            + "server can reach things the sender cannot, such as other services on its own "
            + "network, admin pages that trust local traffic, and the cloud metadata address that "
            + "hands out credentials. This is how a small image proxy or link preview becomes a way "
            + "into everything behind it.",
        Remediation =
            "Accept an identifier and look the address up yourself, or check the host against a "
            + "list you control. If any address has to be allowed, resolve it first, refuse private "
            + "and local ranges, connect to the address you checked, and do not follow redirects.",
        UserDescription =
            "This application will fetch any web address it is told to, from the computer it runs "
            + "on. Somebody who can reach it could use it to look at devices and services on that "
            + "computer's own network that are not meant to be visible from outside.",
        UserRemediation =
            "Do not make this application reachable from the internet or run it on a network with "
            + "devices you would not want a stranger to reach.",
        Pattern = PatternRule.Compile(
            $$"""
            (?:(?<![\w$.])(?:fetch|got|needle|request|axios(?:\.(?:get|post|put|head|request))?|got\.(?:get|post|stream)|superagent\.get|https?\.(?:get|request))\s*\(\s*(?:String\s*\(\s*|decodeURIComponent\s*\(\s*|new\s+URL\s*\(\s*|\{\s*url\s*:\s*)*{{NodeRequestValue}}(?:\.\w+|\[["']\w+["']\])
            |\b(?:requests|httpx)\.(?:get|post|put|head|request|stream)\s*\(\s*(?:url\s*=\s*)?{{PythonRequestValue}}
            |\burlopen\s*\(\s*{{PythonRequestValue}})
            """,
            RegexOptions.IgnorePatternWhitespace),
        Ignore = (match, context) =>
            Heuristics.IsInLineComment(context, match.Index)
            || Heuristics.IsTestOrExampleFile(context.File.RelativePath),
        Reference = "https://owasp.org/www-community/attacks/Server_Side_Request_Forgery",
    };

    /// <summary>
    /// A model loader told it may run code that comes with the model.
    /// </summary>
    /// <remarks>
    /// Separate from VC-CODE-004 because each of these is a safety switch the library ships in
    /// the off position. Somebody turned it on by name, usually because an error message told
    /// them to, so there is no question of whether the pattern means what it looks like.
    /// </remarks>
    private static PatternRule ModelMayRunCode { get; } = new()
    {
        Id = "VC-CODE-012",
        Title = "Model or index loaded with permission to run code",
        Severity = Severity.Medium,
        UserSeverity = Severity.Medium,
        Category = FindingCategory.CodeSafety,
        Description =
            "The application loads an AI model or a saved index with the library's protection "
            + "switched off: trust_remote_code runs Python files that arrive with the model, and "
            + "weights_only=False or allow_dangerous_deserialization accept a format that can run "
            + "code as it loads. Whoever controls the model file or its repository controls what "
            + "runs, and a repository can change after you checked it.",
        Remediation =
            "Remove the option and use a model that does not need it, preferring safetensors files. "
            + "If it is unavoidable, pin the exact revision you reviewed, and never load a model "
            + "whose name or path comes from a user.",
        UserDescription =
            "This application downloads or opens AI model files in a way that lets those files run "
            + "code on your computer. That is fine while the model is what its author published, and "
            + "a problem if it is ever swapped or you load one from somewhere else.",
        UserRemediation = "Only load models in this application from sources you trust.",
        Pattern = PatternRule.Compile(
            """
            \b(?:trust_remote_code\s*=\s*True
            |weights_only\s*=\s*False
            |allow_dangerous_deserialization\s*=\s*True
            |enable_unsafe_deserialization\s*\()
            """,
            RegexOptions.IgnorePatternWhitespace),
        Languages = [SourceLanguage.Python],
        Ignore = (match, context) =>
            Heuristics.IsInLineComment(context, match.Index)
            || Heuristics.IsTestOrExampleFile(context.File.RelativePath),
        Reference = "https://cwe.mitre.org/data/definitions/502.html",
    };
}
