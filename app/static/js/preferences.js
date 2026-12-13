const key = "assay.display.v1";
export const defaults = { density:"comfortable", motion:"system", days:"30", refresh:"15" };
const options = {density:["comfortable","compact"],motion:["system","reduced"],days:["7","30","90","365"],refresh:["0","15","30","60"]};
function validate(input) {
  return Object.fromEntries(Object.entries(options).map(([k,values])=>[k,values.includes(input?.[k]) ? input[k] : defaults[k]]));
}
export function preferences() {
  try { return validate(JSON.parse(localStorage.getItem(key))); } catch { return defaults; }
}
function apply(values) {
  document.documentElement.dataset.density = values.density;
  document.documentElement.dataset.motion = values.motion;
}
export function savePreferences(input) {
  const values=validate(input);
  localStorage.setItem(key,JSON.stringify(values));
  apply(values);
}
apply(preferences());
window.addEventListener("storage", e=>{ if(e.key===key) apply(preferences()); });
