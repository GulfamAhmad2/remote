'use strict';
/*
 * Remote v1.3.1 - viewer coordinate math.
 * Shared by the dashboard (browser global RemoteViewerMath +
 * window.__remoteMapPoint) and the Node protocol tests (require()).
 *
 * fitRect(containerW, containerH, imgW, imgH, mode)
 *   mode 'fit'    : whole image visible inside the container, aspect kept,
 *                   letterboxed (centered) - the viewer default.
 *   mode 'actual' : image at natural pixel size, centered (may overflow).
 *   Returns { x, y, width, height, scale } relative to the container's
 *   top-left corner.
 *
 * mapPoint(rect, imgW, imgH, clientX, clientY, mode)
 *   rect is the CONTAINER's bounding rect { left, top, width, height }
 *   (e.g. screenWrap.getBoundingClientRect()). Returns normalized
 *   { nx, ny } in 0..1 over the displayed image, or null when the point
 *   falls in the letterbox area / outside the image.
 */
(function (root, factory) {
  var api = factory();
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  if (root) {
    root.RemoteViewerMath = api;
    root.__remoteMapPoint = api.mapPoint;
  }
})(typeof window !== 'undefined' ? window : null, function () {
  function fitRect(containerW, containerH, imgW, imgH, mode) {
    if (!(containerW > 0) || !(containerH > 0) || !(imgW > 0) || !(imgH > 0)) return null;
    var scale = mode === 'actual' ? 1 : Math.min(containerW / imgW, containerH / imgH);
    var width = imgW * scale;
    var height = imgH * scale;
    return {
      x: (containerW - width) / 2,
      y: (containerH - height) / 2,
      width: width,
      height: height,
      scale: scale
    };
  }

  function mapPointInRect(displayRect, clientX, clientY) {
    if (!displayRect || !(displayRect.width > 0) || !(displayRect.height > 0)) return null;
    var nx = (clientX - displayRect.left) / displayRect.width;
    var ny = (clientY - displayRect.top) / displayRect.height;
    if (nx < 0 || nx > 1 || ny < 0 || ny > 1) return null;
    return { nx: nx, ny: ny };
  }

  function mapPoint(rect, imgW, imgH, clientX, clientY, mode) {
    if (!rect) return null;
    var fit = fitRect(rect.width, rect.height, imgW, imgH, mode || 'fit');
    if (!fit) return null;
    return mapPointInRect({
      left: rect.left + fit.x,
      top: rect.top + fit.y,
      width: fit.width,
      height: fit.height
    }, clientX, clientY);
  }

  return { fitRect: fitRect, mapPoint: mapPoint, mapPointInRect: mapPointInRect };
});
