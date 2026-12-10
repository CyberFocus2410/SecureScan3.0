export function unsafeRender(el, userHtml, expr) {
  el.innerHTML = userHtml;
  return eval(expr);
}
