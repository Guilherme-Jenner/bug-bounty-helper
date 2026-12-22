import { formatHeaders, isHtml, parseHeaders, previewDocument } from './repeater';

describe('headers do Repetidor', () => {
  it('vai e volta entre texto e mapa', () => {
    const { headers, invalid } = parseHeaders('Accept: text/html\nX-A: a:b\n\nX-A: c');
    expect(invalid).toEqual([]);
    expect(headers).toEqual({ Accept: 'text/html', 'X-A': 'a:b, c' });
    expect(formatHeaders(headers)).toBe('Accept: text/html\nX-A: a:b, c');
  });

  it('aponta a linha sem dois-pontos em vez de descartá-la', () => {
    expect(parseHeaders('Accept text/html').invalid).toEqual(['Accept text/html']);
  });
});

describe('preview', () => {
  it('só aparece para HTML', () => {
    expect(isHtml({ 'content-type': 'text/html; charset=utf-8' })).toBe(true);
    expect(isHtml({ 'Content-Type': 'application/json' })).toBe(false);
  });

  it('põe a CSP antes de tudo e tira o que faria o navegador ir até o alvo', () => {
    const doc = previewDocument(`<html><head>
      <link rel="preconnect" href="https://alvo.test">
      <meta http-equiv="refresh" content="0;url=https://alvo.test">
      <base href="https://alvo.test/"><script>alert(1)</script></head>
      <body><a href="https://alvo.test/x" ping="https://alvo.test/p">ir</a>
      <form action="https://alvo.test/f"><button formaction="https://alvo.test/g">ok</button></form>
      <svg><a xlink:href="https://alvo.test/s"><set attributeName="href" to="https://alvo.test"/></a></svg>
      <template shadowrootmode="open"><a href="https://alvo.test/t">t</a></template>
      <iframe src="https://alvo.test/i"></iframe></body></html>`);

    expect(doc).not.toContain('alvo.test');
    expect(doc).toContain(`default-src 'none'; style-src 'unsafe-inline'; img-src data:`);
    expect(doc.indexOf('Content-Security-Policy')).toBeLessThan(doc.indexOf('<body'));
    expect(doc).toContain('ir</a>');
  });
});
