import { useId } from 'react';

export interface SelectOption {
  value: string;
  label: string;
}

export interface SelectProps {
  label: string;
  options: SelectOption[];
  value: string;
  onChange: (value: string) => void;
  hideLabel?: boolean;
}

export function Select({ label, options, value, onChange, hideLabel = false }: SelectProps) {
  const id = useId();
  return (
    <div className="pim-select">
      <label htmlFor={id} className={hideLabel ? 'pim-visually-hidden' : 'pim-select__label'}>
        {label}
      </label>
      <select id={id} className="pim-select__control" value={value} onChange={(e) => onChange(e.target.value)}>
        {options.map((option) => (
          <option key={option.value} value={option.value}>
            {option.label}
          </option>
        ))}
      </select>
    </div>
  );
}
