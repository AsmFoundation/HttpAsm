// HttpAsm site: options for DocFX's modern template (docs/template/public/main.js).
//
// The modern template imports this module and reads the exported object:
//   - defaultTheme 'auto' follows the reader's OS setting; the toggle still switches it.
//   - iconLinks adds the GitHub icon to the top bar.
//   - configureHljs teaches highlight.js the fence names this site's pages use that its bundled
//     grammars do not know by those names.
//
// The same options as AsmSdk's site (asmfoundation.github.io/AsmSdk), so the foundation's
// project sites behave alike; only the GitHub link differs.
export default {
  defaultTheme: 'auto',
  iconLinks: [
    {
      icon: 'github',
      href: 'https://github.com/AsmFoundation/HttpAsm',
      title: 'HttpAsm on GitHub'
    }
  ],

  /**
   * Registers ```nasm and ```asm as aliases of highlight.js's x86asm grammar, so the NASM blocks
   * (the reference's NASM page, the server written in assembly, the datapath page's sample) are
   * highlighted under the natural fence name; and ```output as an alias of plaintext.
   *
   * Every block on this site names its language, and a program's printed output is named
   * "output" (the foundation's convention: output stays plain). highlight.js knows no such
   * language, so without the alias it would warn in the console for each output block and then
   * leave it plain anyway; with it, the block is plain on purpose and the console stays clean.
   * @param {object} hljs The highlight.js instance the template uses.
   */
  configureHljs: (hljs) => {
    // Alias only to a grammar this highlight.js build has. registerAliases itself never checks;
    // an alias to a missing grammar would leave those blocks plain with a console warning, the
    // same as no alias, so the guard keeps the intent visible rather than changing the outcome.
    // Nothing here may throw: the template calls this before its highlighting pass, and an
    // exception would leave every block on the page unhighlighted.
    if (hljs.getLanguage('x86asm')) {
      hljs.registerAliases(['nasm', 'asm'], { languageName: 'x86asm' })
    }
    if (hljs.getLanguage('plaintext')) {
      hljs.registerAliases(['output'], { languageName: 'plaintext' })
    }
  }
}
