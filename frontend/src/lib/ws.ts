"use client";

import { useEffect, useEffectEvent, useState } from "react";
import { WS_BASE } from "./config.ts";
import type { ContainmentPolicy, TarpitTranscript, TrapHitEvent } from "./types.ts";

export type SocketStatus = "connecting" | "open" | "closed";

export interface SocketHandlers<T> {
  onMessage: (message: T) => void;
  /** Also called after each reconnect. The backend has already subscribed this client. */
  onOpen: () => void;
}

const FIRST_RETRY_MS = 500;
const MAX_RETRY_MS = 10_000;

function useReconnectingSocket<T>(path: string, handlers: SocketHandlers<T>): SocketStatus {
  const [status, setStatus] = useState<SocketStatus>("connecting");
  const onMessage = useEffectEvent(handlers.onMessage);
  const onOpen = useEffectEvent(handlers.onOpen);

  useEffect(() => {
    let socket: WebSocket | undefined;
    let retry = FIRST_RETRY_MS;
    let stopped = false;

    function connect() {
      socket = new WebSocket(WS_BASE + path);
      socket.onopen = () => {
        retry = FIRST_RETRY_MS;
        setStatus("open");
        onOpen();
      };
      socket.onmessage = ({ data }) => {
        let message: T;
        try {
          message = JSON.parse(data);
        } catch {
          return;
        }
        onMessage(message);
      };
      socket.onclose = () => {
        if (stopped) return;
        setStatus("closed");
        timer = setTimeout(connect, retry);
        retry = Math.min(retry * 2, MAX_RETRY_MS);
      };
    }

    // Deferred, so React's development remount never aborts a socket that is still connecting.
    let timer = setTimeout(connect, 0);
    return () => {
      stopped = true;
      clearTimeout(timer);
      socket?.close();
    };
  }, [path]);

  return status;
}

export const useEventsSocket = (handlers: SocketHandlers<TrapHitEvent>) =>
  useReconnectingSocket("/ws/events", handlers);
export const useTarpitSocket = (handlers: SocketHandlers<TarpitTranscript>) =>
  useReconnectingSocket("/ws/tarpit", handlers);
export const useContainmentSocket = (handlers: SocketHandlers<ContainmentPolicy>) =>
  useReconnectingSocket("/ws/containment", handlers);
