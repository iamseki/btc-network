import { forwardRef, memo, Suspense, useEffect, useImperativeHandle, useMemo, useRef, type RefObject, type ForwardedRef } from "react";
import { Canvas, useFrame, useLoader, useThree, type ThreeEvent } from "@react-three/fiber";
import { BackSide, BoxGeometry, BufferAttribute, BufferGeometry, Color, InstancedMesh, Object3D, Spherical, SRGBColorSpace, TextureLoader, Vector3 } from "three";
import { OrbitControls } from "three/examples/jsm/controls/OrbitControls.js";
import { mergeGeometries } from "three/examples/jsm/utils/BufferGeometryUtils.js";
export type GeographicMarker = {
    id: string;
    label: string;
    lat: number;
    lon: number;
    value: number;
};
export type GeographicGlobeHandle = {
    zoom: (factor: number) => void;
    reset: () => void;
};
type GeographicGlobeSceneProps = {
    markers: GeographicMarker[];
    selected: string | null;
    active: boolean;
    reduced: boolean;
    textureUrl: string;
    rotationSpeed: number;
    interactive: boolean;
    onSelect: (id: string | null) => void;
    onHover: (id: string | null) => void;
    onContext: (lost: boolean) => void;
    compact: boolean;
    onLoading: (loading: boolean) => void;
};
export function geographicPosition(lat: number, lon: number, radius = 1.03) {
    const phi = (90 - lat) * Math.PI / 180;
    const theta = lon * Math.PI / 180;
    return new Vector3(radius * Math.sin(phi) * Math.sin(theta), radius * Math.cos(phi), radius * Math.sin(phi) * Math.cos(theta));
}
export const GeographicGlobeScene = memo(forwardRef<GeographicGlobeHandle, GeographicGlobeSceneProps>(function GeographicGlobeScene(props, ref) {
    const labels = useRef<HTMLDivElement>(null);
    return <><Canvas camera={{ position: geographicPosition(18, -28, 3.35).toArray(), fov: 50, near: .01, far: 100 }} dpr={[1, 1.5]} frameloop={props.active ? "demand" : "never"} gl={{ antialias: true, alpha: false }} onPointerMissed={() => { if (props.interactive)
        props.onSelect(null); }}>
    <color attach="background" args={["#000011"]}/>
    <CameraControls {...props} controlRef={ref}/>
    <Suspense fallback={<LoadingAsset onLoading={props.onLoading}/>}>
      <Earth textureUrl={props.textureUrl} onClear={() => { if (props.interactive)
        props.onSelect(null); }}/>
      <CountryMarkers {...props}/>
      <CountryLabels markers={props.markers} layer={labels}/>
    </Suspense>
  </Canvas><div ref={labels} className="pointer-events-none absolute inset-0" aria-hidden="true"/></>;
}));
export function clearGlobeTexture(url: string) {
    useLoader.clear(TextureLoader, url);
}
function LoadingAsset({ onLoading }: {
    onLoading: (loading: boolean) => void;
}) {
    useEffect(() => {
        onLoading(true);
        return () => onLoading(false);
    }, [onLoading]);
    return null;
}
function Earth({ textureUrl, onClear }: {
    textureUrl: string;
    onClear: () => void;
}) {
    const texture = useLoader(TextureLoader, textureUrl);
    texture.colorSpace = SRGBColorSpace;
    return <>
    <ambientLight intensity={2.4}/>
    <directionalLight position={[-3, 5, 4]} intensity={1.4}/>
    <mesh rotation={[0, -Math.PI / 2, 0]} onPointerMove={event => event.stopPropagation()} onClick={event => { event.stopPropagation(); onClear(); }}>
      <sphereGeometry args={[1, 90, 45]}/>
      <meshPhongMaterial map={texture} shininess={2}/>
    </mesh>
    <mesh scale={1.035}>
      <sphereGeometry args={[1, 64, 32]}/>
      <shaderMaterial side={BackSide} transparent depthWrite={false} uniforms={{}} vertexShader="varying vec3 n; varying vec3 v; void main(){vec4 p=modelViewMatrix*vec4(position,1.);n=normalize(normalMatrix*normal);v=normalize(-p.xyz);gl_Position=projectionMatrix*p;}" fragmentShader="varying vec3 n; varying vec3 v; void main(){float a=pow(clamp(1.-abs(dot(n,v)),0.,1.),3.)*.34;gl_FragColor=vec4(.12,.42,.9,a);}"/>
    </mesh>
  </>;
}
function CameraControls({ selected, markers, active, reduced, compact, interactive, rotationSpeed, onContext, controlRef }: GeographicGlobeSceneProps & {
    controlRef: ForwardedRef<GeographicGlobeHandle>;
}) {
    const { camera, gl, invalidate } = useThree();
    const controls = useRef<OrbitControls | null>(null);
    const tween = useRef<{
        start: Spherical;
        end: Spherical;
        at: number;
        duration: number;
    } | null>(null);
    const target = useRef(new Vector3());
    const contextCallback = useRef(onContext);
    const previousCompact = useRef(compact);
    contextCallback.current = onContext;
    const defaults = geographicPosition(compact ? 12 : 18, compact ? -18 : -28, compact ? 3.7 : 3.35);
    const animateTo = (position: Vector3, duration = 760) => {
        const start = new Spherical().setFromVector3(camera.position);
        const end = new Spherical().setFromVector3(position);
        while (end.theta - start.theta > Math.PI)
            end.theta -= 2 * Math.PI;
        while (end.theta - start.theta < -Math.PI)
            end.theta += 2 * Math.PI;
        tween.current = { start, end, at: performance.now(), duration: reduced ? 0 : duration };
        invalidate();
    };
    useImperativeHandle(controlRef, () => ({
        zoom: factor => animateTo(camera.position.clone().multiplyScalar(factor).clampLength(2.28, 4.15), 320),
        reset: () => animateTo(defaults),
    }));
    useEffect(() => {
        const instance = new OrbitControls(camera, gl.domElement);
        instance.enableDamping = true;
        instance.dampingFactor = .08;
        instance.minDistance = 2.28;
        instance.maxDistance = 5.2;
        controls.current = instance;
        const changed = () => invalidate();
        const interrupted = () => { tween.current = null; };
        const lost = (event: Event) => { event.preventDefault(); contextCallback.current(true); };
        const restored = () => { contextCallback.current(false); invalidate(); };
        instance.addEventListener("change", changed);
        instance.addEventListener("start", interrupted);
        gl.domElement.addEventListener("webglcontextlost", lost);
        gl.domElement.addEventListener("webglcontextrestored", restored);
        camera.position.copy(defaults);
        camera.lookAt(target.current);
        invalidate();
        return () => {
            instance.removeEventListener("change", changed);
            instance.removeEventListener("start", interrupted);
            instance.dispose();
            gl.domElement.removeEventListener("webglcontextlost", lost);
            gl.domElement.removeEventListener("webglcontextrestored", restored);
            controls.current = null;
        };
    }, [camera, gl, invalidate]);
    const selectedMarker = markers.find(marker => marker.id === selected);
    useEffect(() => {
        if (selectedMarker)
            animateTo(geographicPosition(selectedMarker.lat, selectedMarker.lon, 2.28));
        else if (previousCompact.current !== compact)
            animateTo(defaults, 0);
        previousCompact.current = compact;
        invalidate();
    }, [selected, selectedMarker?.lat, selectedMarker?.lon, compact]);
    useEffect(() => { invalidate(); }, [active, reduced]);
    useEffect(() => { if (controls.current)
        controls.current.enabled = interactive && active; }, [interactive, active]);
    useFrame((_, delta) => {
        if (!active || !controls.current)
            return;
        const move = tween.current;
        if (move) {
            const t = !reduced && move.duration ? Math.min(1, (performance.now() - move.at) / move.duration) : 1;
            const eased = 1 - Math.pow(1 - t, 3);
            const spherical = new Spherical(move.start.radius + (move.end.radius - move.start.radius) * eased, move.start.phi + (move.end.phi - move.start.phi) * eased, move.start.theta + (move.end.theta - move.start.theta) * eased);
            camera.position.setFromSpherical(spherical);
            if (t === 1)
                tween.current = null;
            else
                invalidate();
        }
        controls.current.autoRotate = !reduced && !selected && !move;
        controls.current.autoRotateSpeed = rotationSpeed;
        controls.current.update(Math.min(delta, .1));
        if (controls.current.autoRotate)
            invalidate();
    });
    return null;
}
function rackGeometry() {
    const parts: BufferGeometry[] = [];
    for (const [size, position, color] of [
        [[.10, .18, .065], [0, 0, 0], "#94a3b8"],
        [[.074, .028, .008], [0, .048, .036], "#334155"],
        [[.074, .028, .008], [0, 0, .036], "#334155"],
        [[.074, .028, .008], [0, -.048, .036], "#334155"],
        [[.012, .012, .01], [.025, .048, .042], "#f5b301"],
        [[.012, .012, .01], [.025, 0, .042], "#f5b301"],
        [[.012, .012, .01], [.025, -.048, .042], "#f5b301"],
    ] as const) {
        const part = new BoxGeometry(size[0], size[1], size[2]);
        part.translate(position[0], position[1], position[2]);
        const rgb = new Color(color);
        const colors = new Float32Array(part.attributes.position.count * 3);
        for (let i = 0; i < colors.length; i += 3) {
            colors[i] = rgb.r;
            colors[i + 1] = rgb.g;
            colors[i + 2] = rgb.b;
        }
        part.setAttribute("color", new BufferAttribute(colors, 3));
        parts.push(part);
    }
    const result = mergeGeometries(parts)!;
    parts.forEach(part => part.dispose());
    return result;
}
function CountryMarkers({ markers, selected, interactive, onSelect, onHover }: GeographicGlobeSceneProps) {
    const mesh = useRef<InstancedMesh>(null);
    const geometry = useMemo(() => rackGeometry(), []);
    const { invalidate } = useThree();
    useEffect(() => () => geometry.dispose(), [geometry]);
    useEffect(() => {
        if (!mesh.current)
            return;
        const object = new Object3D();
        const maximum = Math.max(1, ...markers.map(marker => marker.value));
        markers.forEach((marker, index) => {
            const position = geographicPosition(marker.lat, marker.lon, 1.075);
            object.position.copy(position);
            object.lookAt(position.clone().multiplyScalar(2));
            object.scale.setScalar(.42 + Math.sqrt(marker.value / maximum) * .32);
            object.updateMatrix();
            mesh.current!.setMatrixAt(index, object.matrix);
            mesh.current!.setColorAt(index, new Color(marker.id === selected ? "#ffb800" : "#ffffff"));
        });
        mesh.current.instanceMatrix.needsUpdate = true;
        if (mesh.current.instanceColor)
            mesh.current.instanceColor.needsUpdate = true;
        mesh.current.computeBoundingSphere();
        mesh.current.computeBoundingBox();
        invalidate();
    }, [markers, selected, invalidate]);
    function hover(event: ThreeEvent<PointerEvent>) {
        event.stopPropagation();
        if (interactive)
            onHover(markers[event.instanceId ?? -1]?.id ?? null);
    }
    function select(event: ThreeEvent<MouseEvent>) {
        event.stopPropagation();
        if (interactive)
            onSelect(markers[event.instanceId ?? -1]?.id ?? null);
    }
    return <instancedMesh ref={mesh} args={[geometry, undefined, markers.length]} onPointerMove={hover} onPointerOut={() => onHover(null)} onClick={select}>
    <meshStandardMaterial vertexColors roughness={.72} metalness={.15}/>
  </instancedMesh>;
}
function CountryLabels({ markers, layer }: {
    markers: GeographicMarker[];
    layer: RefObject<HTMLDivElement | null>;
}) {
    const elements = useRef<HTMLSpanElement[]>([]);
    const vectors = useMemo(() => markers.map(marker => geographicPosition(marker.lat, marker.lon, 1.065)), [markers]);
    useEffect(() => {
        if (!layer.current)
            return;
        elements.current = markers.map(marker => {
            const label = document.createElement("span");
            label.textContent = marker.label;
            label.className = "geographic-globe-label absolute left-0 top-0 rounded-md border border-primary/70 bg-background/90 px-1 font-mono text-[9px] leading-4 text-platinum-strong";
            layer.current!.appendChild(label);
            return label;
        });
        return () => { elements.current.forEach(el => el.remove()); elements.current = []; };
    }, [markers, layer]);
    useFrame(({ camera, size }) => {
        vectors.forEach((position, i) => {
            const element = elements.current[i];
            if (!element)
                return;
            const visible = position.dot(camera.position) > 1.08;
            element.style.display = visible ? "block" : "none";
            if (!visible)
                return;
            const projected = position.clone().project(camera);
            element.style.transform = `translate(${(projected.x + 1) * size.width / 2}px,${(1 - projected.y) * size.height / 2 + 20}px) translate(-50%,-50%)`;
        });
    });
    return null;
}
