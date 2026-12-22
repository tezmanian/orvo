import { describe, expect, it } from 'vitest';
import {
  deviceResourceId,
  formatUptime,
  mapClients,
  mapDevices,
  mapSites,
  normalizeStatus,
} from './mapping.js';

describe('mapping', () => {
  it('maps sites', () => {
    expect(mapSites({ sites: [{ id: 's1', name: 'default', description: 'Home' }] })).toEqual([
      { id: 's1', name: 'default', description: 'Home' },
    ]);
  });

  it('maps devices with model, ip, status, uptime, firmware and resource id', () => {
    const rows = mapDevices(
      {
        devices: [
          {
            id: 'd1',
            name: 'AP',
            model: 'U6-Pro',
            ip: '192.168.1.2',
            mac: 'AA:BB:CC:DD:EE:FF',
            status: 'online',
            uptimeSeconds: 90_061,
            firmware: '6.6.1',
          },
        ],
      },
      'home',
      'default',
    );
    expect(rows).toEqual([
      {
        id: 'home:default:aa:bb:cc:dd:ee:ff',
        name: 'AP',
        model: 'U6-Pro',
        ip: '192.168.1.2',
        mac: 'aa:bb:cc:dd:ee:ff',
        status: 'online',
        uptime: '1d 1h 1m',
        firmware: '6.6.1',
      },
    ]);
  });

  it('uses empty values for missing fields and ignores unexpected ones', () => {
    const [row] = mapDevices({ devices: [{ name: 'x', extra: { a: 1 } }] }, 'home', 'default');
    expect(row).toMatchObject({ name: 'x', model: '', ip: '', status: '', uptime: '', id: '' });
    expect(row).not.toHaveProperty('extra');
  });

  it('drops invalid items and invalid results', () => {
    expect(
      mapDevices({ devices: [42, { uptimeSeconds: 'x' }, { name: 'ok' }] }, 'h', 's'),
    ).toHaveLength(1);
    expect(mapDevices('nope', 'h', 's')).toEqual([]);
    expect(mapClients({ clients: 'nope' })).toEqual([]);
  });

  it('maps clients and normalises the connection', () => {
    expect(
      mapClients({
        clients: [
          {
            name: 'Phone',
            ip: '10.0.0.5',
            mac: 'AA:AA:AA:AA:AA:AA',
            connection: 'Wireless',
            ssid: 'Home',
          },
          { name: 'PC', connection: 'weird' },
        ],
      }),
    ).toEqual([
      {
        name: 'Phone',
        ip: '10.0.0.5',
        mac: 'aa:aa:aa:aa:aa:aa',
        connection: 'wireless',
        ssid: 'Home',
      },
      { name: 'PC', ip: '', mac: '', connection: '', ssid: '' },
    ]);
  });

  it('formats uptime and status', () => {
    expect(formatUptime(undefined)).toBe('');
    expect(formatUptime(59)).toBe('0m');
    expect(formatUptime(3700)).toBe('1h 1m');
    expect(normalizeStatus('ONLINE')).toBe('online');
    expect(normalizeStatus('rebooting')).toBe('unknown');
  });

  it('builds resource ids only from valid parts', () => {
    expect(deviceResourceId('home', 'default', 'AA:BB:CC:DD:EE:FF')).toBe(
      'home:default:aa:bb:cc:dd:ee:ff',
    );
    expect(deviceResourceId('ho:me', 'default', 'aa:bb:cc:dd:ee:ff')).toBeUndefined();
    expect(deviceResourceId('home', 'default', 'nope')).toBeUndefined();
  });
});
