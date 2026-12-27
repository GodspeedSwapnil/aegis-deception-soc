import type { ButtonHTMLAttributes } from "react";

export function Button({ className = "", ...props }: ButtonHTMLAttributes<HTMLButtonElement>) {
  return (
    <button
      type="button"
      className={`cursor-pointer rounded border border-line bg-raised px-3 py-1.5 text-sm font-medium hover:border-signal disabled:cursor-default disabled:opacity-50 disabled:hover:border-line ${className}`}
      {...props}
    />
  );
}
