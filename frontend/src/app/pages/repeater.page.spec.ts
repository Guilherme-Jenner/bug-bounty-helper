import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { signal } from '@angular/core';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { ProjectStore } from '../core/project.store';
import { RepeaterExchange, RepeaterTab } from '../core/repeater';
import { RepeaterPage } from './repeater.page';

const tab = (id: string, method: string): RepeaterTab => ({
  id, method, name: `${method} /v1/${id}`, url: `https://api.alvo.test/v1/${id}`,
  headers: { Accept: 'application/json' }, body: '', session: 'Unauthenticated',
});

const exchange: RepeaterExchange = {
  id: 'e1', method: 'DELETE', url: 'https://api.alvo.test/v1/a', requestHeaders: {}, requestBody: '',
  session: 'Unauthenticated', statusCode: 200, responseHeaders: { 'Content-Type': 'text/html' },
  responseBody: '<p>oi</p><a href="https://api.alvo.test">x</a>', durationMs: 5, sentAtUtc: '2026-12-21T12:00:00Z',
  matches: [{ session: 'AccountA', same: ['cpf'], different: ['email'] }],
};

describe('RepeaterPage', () => {
  let fixture: ComponentFixture<RepeaterPage>;
  let http: HttpTestingController;
  let el: HTMLElement;

  const settle = async () => {
    for (let i = 0; i < 3; i++) {
      await new Promise(r => setTimeout(r));
      fixture.detectChanges();
    }
  };
  const answerReads = async (history: RepeaterExchange[] = []) => {
    await settle();
    for (const req of http.match(r => r.method === 'GET')) {
      // trocar de aba cancela a leitura anterior
      if (req.cancelled) continue;
      const url = req.request.url;
      if (url.endsWith('/repeater')) req.flush([tab('a', 'DELETE'), tab('b', 'GET')]);
      else if (url.endsWith('/history')) req.flush(history);
      else req.flush({ isAllowed: true, reason: 'ok' });
    }
    await settle();
  };
  const button = (label: string) =>
    [...el.querySelectorAll('button')].find(b => b.textContent!.trim() === label)!;

  beforeEach(async () => {
    HTMLDialogElement.prototype.showModal = function () { this.open = true; };
    HTMLDialogElement.prototype.close = function () { this.open = false; };
    TestBed.configureTestingModule({
      providers: [
        provideHttpClient(), provideHttpClientTesting(),
        { provide: ProjectStore, useValue: { projectId: signal('p1') } },
      ],
    });
    fixture = TestBed.createComponent(RepeaterPage);
    http = TestBed.inject(HttpTestingController);
    el = fixture.nativeElement;
    await answerReads();
  });

  it('navega entre as abas pelo teclado', async () => {
    const tabs = () => [...el.querySelectorAll<HTMLButtonElement>('[role="tab"]')];
    expect(tabs().map(t => t.getAttribute('aria-selected'))).toEqual(['true', 'false']);

    tabs()[0].dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true }));
    await answerReads();

    expect(tabs().map(t => t.getAttribute('aria-selected'))).toEqual(['false', 'true']);
    expect(tabs().map(t => t.tabIndex)).toEqual([-1, 0]);
  });

  it('só confirma o envio depois que o backend pede, e uma vez', async () => {
    button('Enviar').click();
    await settle();
    const first = http.expectOne('/api/repeater/a/send');
    expect(first.request.body.confirmed).toBe(false);
    first.flush({ error: 'DELETE pode alterar dados no alvo.', needsConfirmation: true },
      { status: 409, statusText: 'Conflict' });
    await settle();

    const dialog = el.querySelector('dialog')!;
    expect(dialog.open).toBe(true);
    expect(dialog.textContent).toContain('DELETE');
    expect(dialog.textContent).toContain('https://api.alvo.test/v1/a');
    expect(dialog.textContent).toContain('Sem auth');
    http.expectNone('/api/repeater/a/send');

    button('Enviar mesmo assim').click();
    await settle();
    const second = http.expectOne('/api/repeater/a/send');
    expect(second.request.body.confirmed).toBe(true);
    second.flush(exchange);
    await answerReads([exchange]);
  });

  it('diz quais campos batem com a captura', async () => {
    button('Enviar').click();
    await settle();
    http.expectOne('/api/repeater/a/send').flush(exchange);
    await answerReads([exchange]);

    const text = el.querySelector('[aria-label="Comparação com a captura"]')!.textContent!;
    expect(text).toContain('Sessão A');
    expect(text).toMatch(/Iguais:\s*cpf/);
    expect(text).toMatch(/Diferentes:\s*email/);
  });

  it('mostra o HTML só num iframe sem permissões e sem links', async () => {
    button('Enviar').click();
    await settle();
    http.expectOne('/api/repeater/a/send').flush(exchange);
    await answerReads([exchange]);

    button('Preview').click();
    await settle();

    const frame = el.querySelector('iframe')!;
    expect(frame.getAttribute('sandbox')).toBe('');
    expect(frame.srcdoc).toContain('Content-Security-Policy');
    expect(frame.srcdoc).not.toContain('href=');
  });
});
