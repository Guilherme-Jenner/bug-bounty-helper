import { applyStoredTheme, storedTheme } from './theme';

describe('tema salvo', () => {
  beforeEach(() => {
    localStorage.clear();
    delete document.documentElement.dataset['theme'];
  });

  it.each(['light', 'dark'])('aplica %s', theme => {
    localStorage.setItem('sg.theme', theme);
    applyStoredTheme();
    expect(document.documentElement.dataset['theme']).toBe(theme);
  });

  it.each(['Dark', 'azul', '', '"dark"'])('ignora e apaga o valor inválido %j', value => {
    localStorage.setItem('sg.theme', value);
    applyStoredTheme();
    expect(document.documentElement.dataset['theme']).toBeUndefined();
    expect(localStorage.getItem('sg.theme')).toBeNull();
  });

  it('sem valor salvo, segue o sistema', () => {
    expect(storedTheme()).toBeNull();
  });
});
