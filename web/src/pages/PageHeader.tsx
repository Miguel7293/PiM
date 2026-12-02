export function PageHeader({ title, subtitle }: { title: string; subtitle?: string }) {
  return (
    <div className="pim-page-header">
      <h1>{title}</h1>
      {subtitle && <p>{subtitle}</p>}
    </div>
  );
}
