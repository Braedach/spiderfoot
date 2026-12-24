/**
 * The bell's store: events from the server, and what this browser has read or dismissed.
 */
import { describe, it, expect, beforeEach } from 'vitest';
import { useNotificationStore } from '../../lib/notifications';
import type { NotifyFeedEvent } from '../../lib/api';

const event = (id: string, secondsFromNow: number): NotifyFeedEvent => ({
  id, type: 'scan.failed', target: 'example.com', title: id, message: '', link: '/scans/A1', created: Math.floor(Date.now() / 1000) + secondsFromNow,
});
const store = () => useNotificationStore.getState();

describe('notification store', () => {
  beforeEach(() => {
    localStorage.clear();
    useNotificationStore.setState({ notifications: [], unreadCount: 0 });
  });

  it('counts only what happened after the first visit as unread', () => {
    store().sync([event('new', 60), event('old', -60)]);
    expect(store().notifications.map((n) => [n.id, n.read])).toEqual([['new', false], ['old', true]]);
    expect(store().unreadCount).toBe(1);
    expect(store().notifications[0]).toMatchObject({ type: 'scan_failed', href: '/scans/A1' });
  });

  it('remembers what was read and dismissed when the server sends it again', () => {
    const events = [event('a', 60), event('b', 61), event('c', 62)];
    store().sync(events);
    store().markRead('a');
    store().remove('b');
    store().sync(events);
    expect(store().notifications.map((n) => [n.id, n.read])).toEqual([['c', false], ['a', true]]);
    store().clear();
    store().sync(events);
    expect(store().notifications).toEqual([]);
  });
});
