// [esquema://][*.]host[:porta][/caminho]. A regra completa (sufixos públicos, hospedagens compartilhadas)
// fica no backend; aqui só se evita mandar o que é obviamente inválido.
const RULE = /^(https?:\/\/)?(\*\.)?([a-z0-9-]+\.)+[a-z0-9-]{2,}(:\d{1,5})?(\/[^\s?#]*)?$/;
const PATH = /^\/[^\s?#]+$/;

/** Barra regras largas demais ('*', '*.com') antes de irem para a API. */
export function isValidRule(value: string, allow: boolean): boolean {
  if (allow) return RULE.test(value);
  return RULE.test(value) || PATH.test(value);
}
