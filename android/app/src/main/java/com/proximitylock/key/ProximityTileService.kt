package com.proximitylock.key

import android.service.quicksettings.Tile
import android.service.quicksettings.TileService

/** Quick Settings tile for one-tap pause/resume of the proximity beacon. */
class ProximityTileService : TileService() {

    override fun onStartListening() {
        super.onStartListening()
        refreshTile()
    }

    override fun onClick() {
        super.onClick()
        val prefs = KeyStorePrefs(this)
        if (!prefs.hasValidSecret()) {
            return
        }
        if (BeaconService.isRunning) {
            BeaconService.stop(this)
        } else {
            BeaconService.start(this)
        }
        refreshTile()
    }

    private fun refreshTile() {
        val tile = qsTile ?: return
        val prefs = KeyStorePrefs(this)
        if (!prefs.hasValidSecret()) {
            tile.state = Tile.STATE_UNAVAILABLE
            tile.subtitle = "Not paired"
        } else if (BeaconService.isRunning) {
            tile.state = Tile.STATE_ACTIVE
            tile.subtitle = prefs.powerProfile.id.replace("_", " ")
        } else {
            tile.state = Tile.STATE_INACTIVE
            tile.subtitle = "Paused"
        }
        tile.updateTile()
    }
}
