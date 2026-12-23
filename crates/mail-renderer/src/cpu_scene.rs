//! Safe `PaintScene` wrapper for CPU rasterization (`vello_cpu`).
//!
//! Filters out panic-prone color-matrix/backdrop filters and clamps extreme
//! blur/spread radii before commands reach `anyrender_vello_cpu`.

use anyrender::{
    AntiAliasing, BoxShadowKind, Filter, Glyph, GlyphPixelSnap, MaskMode, NonUniformRoundedRect,
    NormalizedCoord, PaintRef, PaintScene, RenderContext, ResourceId, RegisterResourceError,
    Scene,
};
use vello_cpu::kurbo::{Affine, Shape, Stroke, Vec2};
use vello_cpu::peniko::{BlendMode, Color, Fill, FontData, ImageBrushRef, StyleRef};
use std::any::Any;
use std::sync::Arc;

/// Maximum box-shadow blur `std_dev` allowed in logical pixels.
pub const MAX_BLUR_STD_DEV: f64 = 64.0;
/// Maximum absolute box-shadow spread allowed in logical pixels.
pub const MAX_SHADOW_SPREAD: f64 = 128.0;

/// Hardened `PaintScene` adapter protecting `vello_cpu` from malicious CSS
/// filter graphs and unbounded blur allocations.
pub struct CpuScene<'a, S: PaintScene> {
    inner: &'a mut S,
}

impl<'a, S: PaintScene> CpuScene<'a, S> {
    pub fn new(inner: &'a mut S) -> Self {
        Self { inner }
    }
}

impl<S: PaintScene> RenderContext for CpuScene<'_, S> {
    fn try_register_custom_resource(
        &mut self,
        resource: Box<dyn Any>,
    ) -> Result<ResourceId, RegisterResourceError> {
        self.inner.try_register_custom_resource(resource)
    }

    fn unregister_resource(&mut self, resource_id: ResourceId) {
        self.inner.unregister_resource(resource_id);
    }

    fn renderer_specific_context(&self) -> Option<Box<dyn Any>> {
        self.inner.renderer_specific_context()
    }
}

impl<S: PaintScene> PaintScene for CpuScene<'_, S> {
    fn reset(&mut self) {
        self.inner.reset();
    }

    fn push_layer(
        &mut self,
        fill: Fill,
        blend: impl Into<BlendMode>,
        alpha: f32,
        transform: Affine,
        clip: &impl Shape,
        _filter: Option<Arc<Filter>>,
        _backdrop_filter: Option<Arc<Filter>>,
    ) {
        // Strip arbitrary filter / backdrop-filter graphs to avoid color-matrix
        // panics and unbounded filter-region allocations inside vello_cpu.
        self.inner.push_layer(
            fill,
            blend,
            alpha.clamp(0.0, 1.0),
            transform,
            clip,
            None,
            None,
        );
    }

    fn push_clip_layer(&mut self, fill: Fill, transform: Affine, clip: &impl Shape) {
        self.inner.push_clip_layer(fill, transform, clip);
    }

    fn push_mask_layer(&mut self, fill: Fill, mode: MaskMode, transform: Affine, clip: &impl Shape) {
        self.inner.push_mask_layer(fill, mode, transform, clip);
    }

    fn pop_layer(&mut self) {
        self.inner.pop_layer();
    }

    fn stroke<'a>(
        &mut self,
        style: &Stroke,
        transform: Affine,
        brush: impl Into<PaintRef<'a>>,
        brush_transform: Option<Affine>,
        shape: &impl Shape,
        anti_aliasing: AntiAliasing,
    ) {
        self.inner
            .stroke(style, transform, brush, brush_transform, shape, anti_aliasing);
    }

    fn fill<'a>(
        &mut self,
        style: Fill,
        transform: Affine,
        brush: impl Into<PaintRef<'a>>,
        brush_transform: Option<Affine>,
        shape: &impl Shape,
        anti_aliasing: AntiAliasing,
    ) {
        self.inner
            .fill(style, transform, brush, brush_transform, shape, anti_aliasing);
    }

    fn draw_glyphs<'a, 's: 'a>(
        &'s mut self,
        font: &'a FontData,
        font_size: f32,
        pixel_snap: GlyphPixelSnap,
        normalized_coords: &'a [NormalizedCoord],
        embolden: Vec2,
        style: impl Into<StyleRef<'a>>,
        brush: impl Into<PaintRef<'a>>,
        brush_alpha: f32,
        transform: Affine,
        glyph_transform: Option<Affine>,
        glyphs: impl Iterator<Item = Glyph> + Clone,
        anti_aliasing: AntiAliasing,
    ) {
        self.inner.draw_glyphs(
            font,
            font_size,
            pixel_snap,
            normalized_coords,
            embolden,
            style,
            brush,
            brush_alpha,
            transform,
            glyph_transform,
            glyphs,
            anti_aliasing,
        );
    }

    fn draw_box_shadow(
        &mut self,
        transform: Affine,
        box_shape: &NonUniformRoundedRect,
        offset: Vec2,
        spread: f64,
        std_dev: f64,
        color: Color,
        kind: BoxShadowKind,
    ) {
        let clamped_spread = spread.clamp(-MAX_SHADOW_SPREAD, MAX_SHADOW_SPREAD);
        let clamped_std_dev = if std_dev.is_finite() {
            std_dev.clamp(0.0, MAX_BLUR_STD_DEV)
        } else {
            0.0
        };
        self.inner.draw_box_shadow(
            transform,
            box_shape,
            offset,
            clamped_spread,
            clamped_std_dev,
            color,
            kind,
        );
    }

    fn append_scene(&mut self, scene: Scene, scene_transform: Affine) {
        self.inner.append_scene(scene, scene_transform);
    }

    fn draw_image(&mut self, image: ImageBrushRef, transform: Affine) {
        self.inner.draw_image(image, transform);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyrender::NonUniformRoundedRectRadii;
    use vello_cpu::kurbo::Rect;

    #[derive(Default)]
    struct RecordingScene {
        saw_filter: bool,
        last_std_dev: Option<f64>,
        last_spread: Option<f64>,
    }

    impl RenderContext for RecordingScene {}
    impl PaintScene for RecordingScene {
        fn reset(&mut self) {}
        fn push_layer(
            &mut self,
            _fill: Fill,
            _blend: impl Into<BlendMode>,
            _alpha: f32,
            _transform: Affine,
            _clip: &impl Shape,
            filter: Option<Arc<Filter>>,
            backdrop_filter: Option<Arc<Filter>>,
        ) {
            self.saw_filter = filter.is_some() || backdrop_filter.is_some();
        }
        fn push_clip_layer(&mut self, _fill: Fill, _transform: Affine, _clip: &impl Shape) {}
        fn push_mask_layer(&mut self, _fill: Fill, _mode: MaskMode, _transform: Affine, _clip: &impl Shape) {}
        fn pop_layer(&mut self) {}
        fn stroke<'a>(
            &mut self,
            _style: &Stroke,
            _transform: Affine,
            _brush: impl Into<PaintRef<'a>>,
            _brush_transform: Option<Affine>,
            _shape: &impl Shape,
            _anti_aliasing: AntiAliasing,
        ) {
        }
        fn fill<'a>(
            &mut self,
            _style: Fill,
            _transform: Affine,
            _brush: impl Into<PaintRef<'a>>,
            _brush_transform: Option<Affine>,
            _shape: &impl Shape,
            _anti_aliasing: AntiAliasing,
        ) {
        }
        fn draw_glyphs<'a, 's: 'a>(
            &'s mut self,
            _font: &'a FontData,
            _font_size: f32,
            _pixel_snap: GlyphPixelSnap,
            _normalized_coords: &'a [NormalizedCoord],
            _embolden: Vec2,
            _style: impl Into<StyleRef<'a>>,
            _brush: impl Into<PaintRef<'a>>,
            _brush_alpha: f32,
            _transform: Affine,
            _glyph_transform: Option<Affine>,
            _glyphs: impl Iterator<Item = Glyph> + Clone,
            _anti_aliasing: AntiAliasing,
        ) {
        }
        fn draw_box_shadow(
            &mut self,
            _transform: Affine,
            _box_shape: &NonUniformRoundedRect,
            _offset: Vec2,
            spread: f64,
            std_dev: f64,
            _color: Color,
            _kind: BoxShadowKind,
        ) {
            self.last_spread = Some(spread);
            self.last_std_dev = Some(std_dev);
        }
    }

    #[test]
    fn clamps_box_shadow_and_strips_filters() {
        let mut inner = RecordingScene::default();
        let mut scene = CpuScene::new(&mut inner);
        scene.push_layer(
            Fill::NonZero,
            BlendMode::default(),
            1.5,
            Affine::IDENTITY,
            &Rect::new(0.0, 0.0, 10.0, 10.0),
            Some(Arc::new(Filter::new(Rect::new(0.0, 0.0, 10.0, 10.0)))),
            Some(Arc::new(Filter::new(Rect::new(0.0, 0.0, 10.0, 10.0)))),
        );
        scene.draw_box_shadow(
            Affine::IDENTITY,
            &NonUniformRoundedRect::new(
                Rect::new(0.0, 0.0, 10.0, 10.0),
                NonUniformRoundedRectRadii::default(),
            ),
            Vec2::ZERO,
            99999.0,
            99999.0,
            Color::BLACK,
            BoxShadowKind::Outset,
        );
        assert!(!inner.saw_filter);
        assert_eq!(inner.last_spread, Some(MAX_SHADOW_SPREAD));
        assert_eq!(inner.last_std_dev, Some(MAX_BLUR_STD_DEV));
    }
}
