import { create } from "zustand";

export type NotificationKind = "info" | "success" | "warning" | "error";

export interface Notification {
  id: string;
  kind: NotificationKind;
  title: string;
  message?: string;
  createdAt: number;
}

interface NotificationState {
  items: Notification[];
  push: (n: Omit<Notification, "id" | "createdAt">) => void;
  dismiss: (id: string) => void;
  clear: () => void;
}

export const useNotifications = create<NotificationState>((set) => ({
  items: [],
  push: (n) =>
    set((state) => ({
      items: [
        {
          ...n,
          id: crypto.randomUUID(),
          createdAt: Date.now(),
        },
        ...state.items,
      ].slice(0, 50),
    })),
  dismiss: (id) =>
    set((state) => ({ items: state.items.filter((i) => i.id !== id) })),
  clear: () => set({ items: [] }),
}));
