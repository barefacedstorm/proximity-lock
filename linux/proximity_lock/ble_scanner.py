"""Ultra-low-power BlueZ D-Bus BLE scanner with hardware/kernel UUID filtering."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Callable

from .protocol import SERVICE_UUID_STR

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class BleAdvertisement:
    device_path: str
    mac: str
    rssi: int
    tx_power: int | None
    service_data: dict[str, bytes]


class BlueZScanner:
    """Listens for BLE advertisements via org.bluez D-Bus with UUID filtering.

    When filter_uuid is set (default: SERVICE_UUID_STR), BlueZ only wakes up
    this process for packets advertising our Moto G service UUID, avoiding
    wakeups from unrelated nearby Bluetooth devices.
    """

    def __init__(
        self,
        adapter: str = "hci0",
        filter_uuid: str | None = SERVICE_UUID_STR,
        on_advertisement: Callable[[BleAdvertisement], None] | None = None,
        system_bus=None,
    ) -> None:
        import dbus

        self.adapter_name = adapter
        self.adapter_path = f"/org/bluez/{adapter}"
        self.filter_uuid = filter_uuid
        self.on_advertisement = on_advertisement
        self._bus = system_bus or dbus.SystemBus()
        self._discovering = False
        self._paused = False
        # Cache last-seen service data per BlueZ device path (since PropertiesChanged
        # sometimes emits only RSSI after InterfacesAdded already delivered ServiceData).
        self._cached_service_data: dict[str, dict[str, bytes]] = {}
        self._cached_mac: dict[str, str] = {}
        self._cached_tx_power: dict[str, int] = {}

    def _adapter_iface(self):
        import dbus

        obj = self._bus.get_object("org.bluez", self.adapter_path)
        return dbus.Interface(obj, "org.bluez.Adapter1")

    def _extract_service_data(self, raw_sd) -> dict[str, bytes]:
        out: dict[str, bytes] = {}
        if not raw_sd:
            return out
        for uuid_key, byte_arr in raw_sd.items():
            out[str(uuid_key).lower()] = bytes(int(b) for b in byte_arr)
        return out

    def _path_to_mac(self, path: str) -> str:
        # /org/bluez/hci0/dev_AA_BB_CC_DD_EE_FF -> AA:BB:CC:DD:EE:FF
        leaf = path.rsplit("/", 1)[-1]
        if leaf.startswith("dev_"):
            return leaf[4:].replace("_", ":").upper()
        return leaf

    def _emit_if_ready(self, path: str, props: dict) -> None:
        if not path.startswith(self.adapter_path + "/dev_"):
            return

        if "Address" in props:
            self._cached_mac[path] = str(props["Address"]).upper()
        if "TxPower" in props:
            self._cached_tx_power[path] = int(props["TxPower"])
        if "ServiceData" in props:
            sd = self._extract_service_data(props["ServiceData"])
            if sd:
                existing = self._cached_service_data.setdefault(path, {})
                existing.update(sd)

        if "RSSI" not in props:
            return

        rssi = int(props["RSSI"])
        mac = self._cached_mac.get(path) or self._path_to_mac(path)
        sd = self._cached_service_data.get(path, {})
        tx_power = self._cached_tx_power.get(path)

        if self.on_advertisement:
            self.on_advertisement(
                BleAdvertisement(
                    device_path=path,
                    mac=mac,
                    rssi=rssi,
                    tx_power=tx_power,
                    service_data=dict(sd),
                )
            )

    def _on_interfaces_added(self, obj_path, interfaces) -> None:
        if self._paused:
            return
        path = str(obj_path)
        dev_props = interfaces.get("org.bluez.Device1")
        if dev_props:
            self._emit_if_ready(path, dev_props)

    def _on_interfaces_removed(self, obj_path, interfaces) -> None:
        path = str(obj_path)
        if "org.bluez.Device1" in interfaces:
            self._cached_service_data.pop(path, None)
            self._cached_mac.pop(path, None)
            self._cached_tx_power.pop(path, None)

    def _on_properties_changed(self, interface, changed, invalidated, path=None) -> None:
        if self._paused or str(interface) != "org.bluez.Device1" or not path:
            return
        self._emit_if_ready(str(path), changed)

    def _seed_existing_objects(self) -> None:
        """Populate cached ServiceData/Address for devices BlueZ already knows about."""
        import dbus

        try:
            om = dbus.Interface(
                self._bus.get_object("org.bluez", "/"),
                "org.freedesktop.DBus.ObjectManager",
            )
            objects = om.GetManagedObjects()
            for obj_path, ifaces in objects.items():
                path = str(obj_path)
                if not path.startswith(self.adapter_path + "/dev_"):
                    continue
                dev_props = ifaces.get("org.bluez.Device1")
                if not dev_props:
                    continue
                if "Address" in dev_props:
                    self._cached_mac[path] = str(dev_props["Address"]).upper()
                if "TxPower" in dev_props:
                    self._cached_tx_power[path] = int(dev_props["TxPower"])
                if "ServiceData" in dev_props:
                    sd = self._extract_service_data(dev_props["ServiceData"])
                    if sd:
                        self._cached_service_data[path] = sd
        except Exception as exc:
            log.debug("Failed to seed existing BlueZ objects: %s", exc)

    def start(self) -> None:
        import dbus

        self._seed_existing_objects()
        self._bus.add_signal_receiver(
            self._on_interfaces_added,
            dbus_interface="org.freedesktop.DBus.ObjectManager",
            signal_name="InterfacesAdded",
            bus_name="org.bluez",
        )
        self._bus.add_signal_receiver(
            self._on_interfaces_removed,
            dbus_interface="org.freedesktop.DBus.ObjectManager",
            signal_name="InterfacesRemoved",
            bus_name="org.bluez",
        )
        self._bus.add_signal_receiver(
            self._on_properties_changed,
            dbus_interface="org.freedesktop.DBus.Properties",
            signal_name="PropertiesChanged",
            bus_name="org.bluez",
            path_keyword="path",
        )
        self._start_discovery()

    def _start_discovery(self, quiet: bool = False) -> None:
        import dbus

        adapter = self._adapter_iface()
        filt: dict = {
            "Transport": dbus.String("le"),
            "DuplicateData": dbus.Boolean(True),
            # Setting RSSI disables BlueZ's default 8 dB change-suppression threshold
            # so stationary devices continue emitting live RSSI updates.
            "RSSI": dbus.Int16(-100),
        }
        if self.filter_uuid:
            filt["UUIDs"] = dbus.Array([dbus.String(self.filter_uuid)], signature="s")

        try:
            adapter.SetDiscoveryFilter(filt)
        except Exception as exc:
            log.warning("SetDiscoveryFilter(%s) failed: %s; retrying without UUIDs", filt, exc)
            filt.pop("UUIDs", None)
            adapter.SetDiscoveryFilter(filt)

        try:
            adapter.StartDiscovery()
            self._discovering = True
            if quiet:
                log.debug("Refreshed BlueZ LE discovery on %s", self.adapter_name)
            else:
                log.info(
                    "Started BlueZ LE discovery on %s (uuid_filter=%s)",
                    self.adapter_name,
                    self.filter_uuid or "none",
                )
        except Exception as exc:
            if "InProgress" in str(exc):
                self._discovering = True
            else:
                raise

    def stop(self) -> None:
        if not self._discovering:
            return
        try:
            self._adapter_iface().StopDiscovery()
            log.info("Stopped BlueZ LE discovery on %s", self.adapter_name)
        except Exception as exc:
            log.debug("StopDiscovery ignored: %s", exc)
        finally:
            self._discovering = False

    def pause(self) -> None:
        """Pause discovery (e.g. before system suspend)."""
        self._paused = True
        self.stop()

    def resume(self) -> None:
        """Resume discovery (e.g. after system wake)."""
        self._paused = False
        try:
            self._start_discovery()
        except Exception as exc:
            log.error("Failed to resume BLE discovery after wake: %s", exc)

    def refresh(self, forget_unbonded_path: str | None = None) -> None:
        """Restart BlueZ LE discovery to reset both controller and D-Bus caches."""
        if self._paused:
            return
        import time
        import dbus

        try:
            adapter = self._adapter_iface()
            props = dbus.Interface(
                self._bus.get_object("org.bluez", self.adapter_path),
                "org.freedesktop.DBus.Properties",
            )
            if self._discovering:
                adapter.StopDiscovery()
                self._discovering = False
                deadline = time.monotonic() + 1.0
                while time.monotonic() < deadline:
                    if not bool(props.Get("org.bluez.Adapter1", "Discovering")):
                        break
                    time.sleep(0.05)

            # Remove unbonded temporary RPA from BlueZ's D-Bus cache so identical
            # stationary RSSI values trigger a fresh InterfacesAdded on next packet.
            if forget_unbonded_path:
                try:
                    dev_props = dbus.Interface(
                        self._bus.get_object("org.bluez", forget_unbonded_path),
                        "org.freedesktop.DBus.Properties",
                    )
                    paired = bool(dev_props.Get("org.bluez.Device1", "Paired"))
                    bonded = bool(dev_props.Get("org.bluez.Device1", "Bonded"))
                    if not paired and not bonded:
                        adapter.RemoveDevice(forget_unbonded_path)
                except Exception:
                    pass

            self._start_discovery(quiet=True)
        except Exception as exc:
            if "InProgress" in str(exc):
                self._discovering = True
            else:
                log.warning("Failed to refresh BLE discovery: %s", exc)
