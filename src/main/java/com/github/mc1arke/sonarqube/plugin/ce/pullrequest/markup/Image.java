/*
 * Copyright (C) 2019 Michael Clarke
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 3 of the License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program; if not, write to the Free Software Foundation,
 * Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.
 *
 */
package com.github.mc1arke.sonarqube.plugin.ce.pullrequest.markup;

import java.util.Optional;

public final class Image extends Node {

    private final String altText;
    private final String source;
    private final Integer size;

    public Image(String altText, String source) {
        this(altText, source, null);
    }

    /**
     * @param size display width and height in pixels, e.g. to show a 2x image at its intended size
     */
    public Image(String altText, String source, Integer size) {
        super();
        this.altText = altText;
        this.source = source;
        this.size = size;
    }

    Optional<Integer> getSize() {
        return Optional.ofNullable(size);
    }

    String getAltText() {
        return altText;
    }

    String getSource() {
        return source;
    }

    @Override
    boolean isValidChild(Node child) {
        return false;
    }
}
