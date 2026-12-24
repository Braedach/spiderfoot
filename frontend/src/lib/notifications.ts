/**
 * Notification store: what the bell in the sidebar shows.
 *
 * The events come from the server (`sync`), so a scan that ended while the page was closed is there too. What this
 * browser has read or dismissed is kept in localStorage.
 */
import { create } from 'zustand';
import type { NotifyFeedEvent } from './api';
import { safeGetItem, safeSetItem } from './safeStorage';

export type NotificationType =
  | 'scan_complete' | 'scan_failed' | 'scan_stopped' | 'scan_started' | 'domain_changed' | 'domain_failed' | 'system' | 'info';

const FEED_TYPES: Record<string, NotificationType> = {
  'scan.finished': 'scan_complete',
  'scan.failed': 'scan_failed',
  'scan.stopped': 'scan_stopped',
  'domain.changed': 'domain_changed',
  'domain.check_failed': 'domain_failed',
  'mail.moved': 'system',
};

/** `since`: older events count as read. `read` and `gone`: ids read or dismissed one by one. */
interface Seen { since: number; read: string[]; gone: string[] }

const SEEN_KEY = 'notifications_seen';

function loadSeen(): Seen {
  try {
    const seen = JSON.parse(safeGetItem(SEEN_KEY) ?? '') as Partial<Seen>;
    if (typeof seen.since === 'number') return { since: seen.since, read: seen.read ?? [], gone: seen.gone ?? [] };
  } catch { /* first visit in this browser */ }
  const seen = { since: Date.now(), read: [], gone: [] };
  safeSetItem(SEEN_KEY, JSON.stringify(seen));
  return seen;
}

function remember(change: (seen: Seen) => Partial<Seen>): void {
  const seen = loadSeen();
  const next = { ...seen, ...change(seen) };
  safeSetItem(SEEN_KEY, JSON.stringify({ since: next.since, read: next.read.slice(-300), gone: next.gone.slice(-300) }));
}

export interface AppNotification {
  id: string;
  type: NotificationType;
  title: string;
  message: string;
  timestamp: number;
  read: boolean;
  /** Optional link to navigate to */
  href?: string;
}

interface NotificationState {
  notifications: AppNotification[];
  unreadCount: number;
  isOpen: boolean;

  /** Show the server's latest events. */
  sync: (events: NotifyFeedEvent[]) => void;
  /** Add a new notification */
  add: (n: Omit<AppNotification, 'id' | 'timestamp' | 'read'>) => void;
  /** Mark a single notification as read */
  markRead: (id: string) => void;
  /** Mark all notifications as read */
  markAllRead: () => void;
  /** Remove a notification */
  remove: (id: string) => void;
  /** Clear all */
  clear: () => void;
  /** Toggle the notification panel */
  toggle: () => void;
  /** Set open state */
  setOpen: (open: boolean) => void;
}

let counter = 0;

export const useNotificationStore = create<NotificationState>((set) => ({
  notifications: [],
  unreadCount: 0,
  isOpen: false,

  sync: (events) => set((state) => {
    const seen = loadSeen();
    const fromServer = events.filter((e) => !seen.gone.includes(e.id)).map((e): AppNotification => ({
      id: e.id,
      type: FEED_TYPES[e.type] ?? 'info',
      title: e.title,
      message: e.message,
      timestamp: e.created * 1000,
      read: e.created * 1000 <= seen.since || seen.read.includes(e.id),
      href: e.link || undefined,
    }));
    const local = state.notifications.filter((n) => n.id.startsWith('notif-'));
    const notifications = [...local, ...fromServer].sort((a, b) => b.timestamp - a.timestamp).slice(0, 50);
    return { notifications, unreadCount: notifications.filter((n) => !n.read).length };
  }),

  add: (n) => set((state) => {
    const notification: AppNotification = {
      ...n,
      id: `notif-${++counter}-${Date.now()}`,
      timestamp: Date.now(),
      read: false,
    };
    const notifications = [notification, ...state.notifications].slice(0, 50); // Keep last 50
    return {
      notifications,
      unreadCount: notifications.filter((x) => !x.read).length,
    };
  }),

  markRead: (id) => set((state) => {
    remember((seen) => ({ read: [...seen.read, id] }));
    const notifications = state.notifications.map((n) =>
      n.id === id ? { ...n, read: true } : n,
    );
    return {
      notifications,
      unreadCount: notifications.filter((x) => !x.read).length,
    };
  }),

  markAllRead: () => set((state) => {
    remember(() => ({ since: Date.now(), read: [] }));
    return { notifications: state.notifications.map((n) => ({ ...n, read: true })), unreadCount: 0 };
  }),

  remove: (id) => set((state) => {
    remember((seen) => ({ gone: [...seen.gone, id] }));
    const notifications = state.notifications.filter((n) => n.id !== id);
    return {
      notifications,
      unreadCount: notifications.filter((x) => !x.read).length,
    };
  }),

  clear: () => set((state) => {
    remember((seen) => ({ since: Date.now(), gone: [...seen.gone, ...state.notifications.map((n) => n.id)] }));
    return { notifications: [], unreadCount: 0 };
  }),

  toggle: () => set((state) => ({ isOpen: !state.isOpen })),

  setOpen: (open) => set({ isOpen: open }),
}));
