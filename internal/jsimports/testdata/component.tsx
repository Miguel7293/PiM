/*
 * import ghost from "ghost";
 */
import React, {
  useState,
  type ReactNode,
  useMemo as memo,
} from "react";
import type { Config } from "@scope/config/types";
import unused from "unused";
import * as icons from "@scope/icons";
import _ from "lodash";

interface Props<T extends Config> {
  items: T[];
  icon: icons.IconType;
  children?: ReactNode;
}

enum Mode {
  On = 1,
  Off,
}

export function List<T extends Config>({
  items,
  children,
}: Props<T>): JSX.Element {
  const [open, setOpen] = useState<boolean>(
    false,
  );
  const sorted = memo(
    () =>
      _.sortBy(
        items as T[],
        "name",
      ),
    [items],
  );
  return (
    <section
      title={`import("ghost") ${Mode.On}`}
    >
      {/* require("ghost") */}
      it's text, not import "ghost"
      <icons.Arrow
        onClick={() => setOpen(!open)}
      />
      {sorted.map((item) => (
        <li key={String(item)}>{children}</li>
      ))}
    </section>
  );
}
