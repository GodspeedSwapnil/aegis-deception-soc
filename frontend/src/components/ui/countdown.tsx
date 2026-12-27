"use client";

import { useEffect, useState } from "react";
import { duration } from "./format";

/** Time left until a policy expires. The backend sends no message when that happens. */
export function Countdown({ until }: { until: string }) {
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, []);
  return <span className="tabular-nums">{duration((Date.parse(until) - now) / 1000)} left</span>;
}
