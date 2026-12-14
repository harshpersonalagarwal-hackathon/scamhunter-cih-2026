export function format_inr(amount: number): string {
  const options: Intl.NumberFormatOptions = {};
  options["maximumFractionDigits"] = 2;
  return new Intl.NumberFormat("en-IN", options).format(amount);
}
